"""Delegation-chain trust profile — a port of the ``nanda-ans-quilt`` Demo 4 mechanism.

This adapter verifies a *domainless* delegation chain: a `DELEGATION-V1` credential is
issued by an ANS-registered provider to a `did:key` subject, and may be re-delegated down
a chain of subjects. A chain is trustworthy only when every hop is cryptographically
signed **and** the pure delegation-safety rules hold (scope containment, monotonicity,
depth, nested validity windows, freshness, revocation).

Port map: the delegation credential schema, scope rules, and validity/revocation checks,
plus the status-token freshness gate. See ``docs/demo-verifiers.tmp.md`` (Mechanism 4).

Signature primitive — **ES256 (ECDSA P-256) detached JWS**, matching the demo wire: the
signing input is ``b64url(JCS(header)) . b64url(JCS(credential))`` and the signature is a
64-byte IEEE P1363 ``r||s`` blob (base64url). Tampering any credential field changes its
RFC 8785 canonicalization, changes the signing input, and the verification fails. Subjects
and signers are P-256 keys — accepted as PEM, DER, JWK, or a ``did:key`` P-256 identifier
(multicodec ``0x1200``, ``zDnae…``).

Requires the ``[trust]`` extra (``cryptography``). Core never imports this module.
"""

from __future__ import annotations

import base64
import inspect
import json
import time
from collections.abc import Awaitable, Callable, Iterable
from datetime import datetime, timezone
from typing import Any

from sm_bridge.trust._es256_jws import load_ec_p256_public, sign_es256, verify_es256
from sm_bridge.trust.base import ProofResult

SCHEMA_VERSION = "DELEGATION-V1"

# Fixed protected header for the detached JWS. Signer and verifier both canonicalize this
# with JCS, so the signing input is symmetric and reproducible from the credential alone.
_JWS_HEADER: dict[str, str] = {"alg": "ES256", "typ": "delegation+jws"}


# --------------------------------------------------------------------------------------
# RFC 8785 (JCS) canonicalization
# --------------------------------------------------------------------------------------
# Credentials only carry strings, ints, null, arrays of strings, and nested objects, so
# the number-formatting minefield of RFC 8785 §3.2.2.3 never fires. We still sort object
# keys by UTF-16 code unit (§3.2.3) — comparing the utf-16-be encodings orders surrogate
# pairs correctly — so the port stays faithful even for non-ASCII keys.


def jcs_canonical(value: Any) -> bytes:
    """Serialize ``value`` to RFC 8785 canonical JSON bytes (UTF-8, no whitespace)."""
    return _ser(value).encode("utf-8")


def _ser(v: Any) -> str:
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        # No floats in DELEGATION-V1; reject rather than emit a non-canonical number.
        raise TypeError("JCS: floating-point values are not part of the delegation schema")
    if isinstance(v, list):
        return "[" + ",".join(_ser(x) for x in v) + "]"
    if isinstance(v, dict):
        items = sorted(v.items(), key=lambda kv: str(kv[0]).encode("utf-16-be"))
        return "{" + ",".join(json.dumps(str(k), ensure_ascii=False) + ":" + _ser(val) for k, val in items) + "}"
    raise TypeError(f"JCS: unsupported type {type(v).__name__}")


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


# --------------------------------------------------------------------------------------
# Scope containment — port of internal/delegation/scopes.go
# --------------------------------------------------------------------------------------


def scope_covers(s: str, t: str) -> bool:
    """Does scope ``s`` cover ``t`` under the dotted-hierarchy model?

    ``t == s`` (exact), or ``t`` is a strict descendant of ``s`` (``t`` starts with
    ``s + "."``). The label boundary is respected: ``"a.b"`` covers ``"a.b.c"`` but NOT
    ``"a.bc"`` (sibling label), and an ancestor never covers its descendant's scope.
    """
    return t == s or t.startswith(s + ".")


def scope_subset(child_scopes: list[str], parent_scopes: list[str]) -> tuple[bool, str | None]:
    """Is every child scope covered by some parent scope?

    Returns ``(True, None)`` on success, or ``(False, first_uncovered_scope)`` on the
    first child scope no parent covers.
    """
    for c in child_scopes:
        if not any(scope_covers(p, c) for p in parent_scopes):
            return False, c
    return True, None


# --------------------------------------------------------------------------------------
# Signing helpers — real ES256 (ECDSA P-256) detached JWS over the JCS bytes
# --------------------------------------------------------------------------------------

_HEADER_B64 = _b64url(jcs_canonical(_JWS_HEADER))


def signer_pubkey_pem(private_key: Any) -> str:
    """PEM of the P-256 public key — a ``signer_pubkey`` wire value (producers/tests)."""
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    pem: str = (
        private_key.public_key()
        .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        .decode("ascii")
    )
    return pem


def sign_credential(credential: dict[str, Any], private_key: Any) -> str:
    """Sign ``credential`` with ES256 over the detached JWS input → base64url signature."""
    return sign_es256(_HEADER_B64, jcs_canonical(credential), private_key)


def _verify_signature(credential: dict[str, Any], sig_b64url: str, signer_pubkey: Any) -> bool:
    """Real ES256 (P-256) verification of ``sig_b64url`` over ``JCS(credential)``.

    ``signer_pubkey`` may be PEM/DER bytes, a PEM str, a JWK dict, or a ``did:key`` P-256.
    Returns False on any signature/key failure — the rejection *is* the result of the check.
    """
    return verify_es256(_HEADER_B64, jcs_canonical(credential), sig_b64url, signer_pubkey)


# --------------------------------------------------------------------------------------
# Window parsing
# --------------------------------------------------------------------------------------


def _parse_rfc3339(value: str) -> datetime:
    # Python 3.10's fromisoformat does not accept a trailing 'Z'; normalize it.
    normalized = value.replace("Z", "+00:00") if value.endswith("Z") else value
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _window(cred: dict[str, Any]) -> tuple[datetime, datetime]:
    issued = _parse_rfc3339(cred["issuedAt"])
    expires = _parse_rfc3339(cred["expiresAt"])
    return issued, expires


class _ChainError(Exception):
    """Internal signal carrying a verbatim rule-failure reason for :meth:`verify`."""


def _validate_structure(cred: dict[str, Any]) -> None:
    if not cred.get("delegationId"):
        raise _ChainError("malformed credential: delegationId empty")
    if cred.get("schemaVersion") != SCHEMA_VERSION:
        raise _ChainError(
            f"malformed credential: schemaVersion {cred.get('schemaVersion')!r} (want {SCHEMA_VERSION!r})"
        )
    if not cred.get("subject", {}).get("did"):
        raise _ChainError("malformed credential: subject.did empty")
    if not cred.get("scopes"):
        raise _ChainError("malformed credential: scopes empty")
    if int(cred.get("maxRedelegationDepth", 0)) < 0:
        raise _ChainError("malformed credential: maxRedelegationDepth negative")
    try:
        issued, expires = _window(cred)
    except (KeyError, ValueError) as exc:
        raise _ChainError(f"malformed credential: bad validity window ({exc})") from exc
    if not expires > issued:
        raise _ChainError("malformed credential: expiresAt not after issuedAt")


def _validate_chain(
    chain: list[dict[str, Any]],
    provider_scopes: list[str],
    status_tokens: dict[str, dict[str, Any]] | None,
    now: datetime,
    now_ts: float,
) -> None:
    """Port of ``delegation.ValidateChain`` (rules 1-5) + the status-token freshness gate.

    ``chain`` is ROOT-FIRST: ``chain[0]`` is the provider-issued root credential and
    ``chain[-1]`` is the credential being exercised. Raises :class:`_ChainError` with a
    verbatim reason on the first violated rule; returns None only for a fully honest chain.

    ``status_tokens`` are the **verifier's** view of each hop's revocation status. ``None``
    means the verifier has no status source: the structural rules still run (a scope
    escalation is a rejection whatever the revocation state), and the caller then
    withholds VERIFIED because rule 5 could not be checked.
    """
    for i, cred in enumerate(chain):
        _validate_structure(cred)
        did = cred["delegationId"]

        # Linkage — root has no parent; every other hop points at its predecessor.
        parent_ptr = cred.get("parentDelegation")
        if i == 0:
            if parent_ptr is not None:
                raise _ChainError(
                    f"chain parentDelegation linkage broken: root credential {did} has parentDelegation {parent_ptr!r}"
                )
        else:
            prev_id = chain[i - 1]["delegationId"]
            if parent_ptr != prev_id:
                raise _ChainError(
                    f"chain parentDelegation linkage broken: credential {did} does not point at parent {prev_id}"
                )

        # Rule 5 (revocation) + freshness — a fresh ACTIVE status token is required per hop,
        # and it must come from the verifier's own status source (see verify()).
        if status_tokens is not None:
            tok = status_tokens.get(did)
            if tok is None:
                raise _ChainError(f"stale status token: no status token for {did}")
            status = tok.get("status")
            if status == "REVOKED":
                raise _ChainError(f"revoked credential in chain: {did} (chain broken)")
            if status != "ACTIVE":
                raise _ChainError(f"stale status token: {did} status {status!r} is not ACTIVE")
            exp = tok.get("exp")
            if exp is None or float(exp) < now_ts:
                raise _ChainError(
                    f"stale status token: {did} exp {exp} < now {int(now_ts)}"
                )

        # Rule 4b — inside its own window at `now`.
        issued, expires = _window(cred)
        if now < issued or not now < expires:
            raise _ChainError(
                f"credential outside its validity window at evaluation time: {did} "
                f"(window {cred['issuedAt']} .. {cred['expiresAt']}, now {now.isoformat()})"
            )

        # Rule 3 — redelegations below credential i must fit its budget.
        below = len(chain) - 1 - i
        max_depth = int(cred.get("maxRedelegationDepth", 0))
        if below > max_depth:
            raise _ChainError(
                f"redelegation depth exceeded: credential {did} allows depth {max_depth} "
                f"but has {below} redelegation(s) below it"
            )

        if i == 0:
            # Rule 1 — issuance coverage: root scopes ⊆ provider scopes.
            ok, uncovered = scope_subset(cred["scopes"], provider_scopes)
            if not ok:
                raise _ChainError(
                    f"scope escalation: {uncovered!r} not covered by provider scopes"
                )
            continue

        parent = chain[i - 1]

        # Rule 2 — monotone scopes (child ⊆ parent).
        ok, uncovered = scope_subset(cred["scopes"], parent["scopes"])
        if not ok:
            raise _ChainError(
                f"scope escalation: {uncovered!r} of {did} not covered by parent "
                f"{parent['delegationId']} scopes"
            )

        # Rule 4a — nested windows (child window ⊆ parent window).
        p_issued, p_expires = _window(parent)
        if issued < p_issued or expires > p_expires:
            raise _ChainError(
                f"child validity window not nested in parent window: {did} "
                f"[{cred['issuedAt']}, {cred['expiresAt']}] not inside parent "
                f"{parent['delegationId']} [{parent['issuedAt']}, {parent['expiresAt']}]"
            )


# A P-256 did:key is 57 characters. The cap keeps base58 decoding of a hostile value cheap.
_MAX_DID_KEY = 200


def _same_key(a: Any, b: Any) -> bool:
    return bool(a.public_numbers() == b.public_numbers())


def _delegate_key(credential: dict[str, Any]) -> Any | None:
    """The key a credential's ``subject.did`` names, or None when it names none we can read.

    Only a P-256 ``did:key`` carries its own key. Any other DID needs a resolver this
    profile does not have, so whoever signed the next hop cannot be tied to it.
    """
    did = credential["subject"]["did"]
    if not isinstance(did, str) or not did.startswith("did:key:") or len(did) > _MAX_DID_KEY:
        return None
    try:
        return load_ec_p256_public(did)
    except Exception:  # noqa: BLE001 - any unreadable identifier is "no key"
        return None


#: A verifier-side revocation-status source: ``delegationId -> status token | None``, where
#: a token is ``{"status": "ACTIVE"|"REVOKED", "exp": <unix seconds>}``. Sync or async.
StatusSource = Callable[[str], "dict[str, Any] | None | Awaitable[dict[str, Any] | None]"]


class NandaDelegationProfile:
    """Trust profile: verify a DELEGATION-V1 chain end-to-end.

    Evidence shape (all keys under ``evidence``)::

        {
          "chain": [<credential dict>, ...],          # ROOT-FIRST: chain[0] = root
          "signatures": {delegationId: {"sig_b64": ..., "signer_pubkey": ...}},
          "provider_scopes": [<scope>, ...],          # a claim; see below
        }

    The evidence is supplied by the subject being verified, so nothing in it can say whom
    to trust. These inputs come from the verifier:

    * ``provider_key`` — the root issuer's P-256 key (PEM, DER, JWK, ``did:key`` or a key
      object). The root credential must be signed by it. A ``signer_pubkey`` in the
      evidence only shows that *some* key signed.
    * ``provider_scopes`` — what that provider may delegate. The evidence's own
      ``provider_scopes`` is a claim: it can only fail a chain, never pass one.
    * Every later hop must be signed by the key its parent's ``subject.did`` names, which
      must be a P-256 ``did:key``. Another key is ``FAILED``; a DID whose key cannot be
      read is ``NOT_VERIFIED`` (``delegate_key_unverified``).

    * ``now`` — the evaluation instant. It is the verifier's UTC wall clock. An
      evidence-supplied ``now`` is ignored unless the profile was built with
      ``trust_evidence_clock=True``, which exists so offline tests and demos can pin an
      instant; it is **test-only** and must never be set on a verifier that decides
      anything, since it lets an expired delegate choose the time it is judged at.
    * ``status_tokens`` — per-hop revocation status. A subject asserting its own
      delegation is ``ACTIVE`` is a claim, not a check, so evidence-supplied tokens are
      ignored. Rule 5 is checked against ``status_source`` — a verifier-side callable
      ``delegationId -> token | None`` (sync or async) that the operator controls (a
      revocation list, a status endpoint, a cache the verifier fills). Without one, a
      chain that passes every other check is ``NOT_VERIFIED`` with reason
      ``status_unverified`` — never VERIFIED.

    HONESTY CONTRACT:
      * VERIFIED only after (a) a real ES256 signature check passes for every credential,
        under the verifier's provider key for the root and the parent's delegate key for
        each later hop, AND (b) every ValidateChain rule holds at the verifier's clock AND
        (c) the verifier's own status source reports a fresh ACTIVE token for every hop.
      * A stale/absent status token (from the verifier's source), a revoked hop, a rule
        violation, or a forged signature → FAILED (with the verbatim reason).
      * Missing chain / signatures / provider_scopes, an unsigned hop we cannot check, or
        no status source, provider key or provider scopes → NOT_VERIFIED (an honest "unknown", never a fabricated pass).
    """

    profile_id = "nanda-delegation"
    _METHOD = "delegation-chain"
    _MAX_CHAIN = 64  # DoS bound on chain length (real chains are a few hops deep)

    def __init__(
        self,
        *,
        provider_key: Any | None = None,
        provider_scopes: Iterable[str] | None = None,
        status_source: StatusSource | None = None,
        trust_evidence_clock: bool = False,
    ) -> None:
        """``provider_key`` raises ``ValueError`` when it is not a P-256 key."""
        if isinstance(provider_scopes, str):
            raise TypeError("provider_scopes must be a collection of scopes, not a string")
        self._provider_key = None if provider_key is None else load_ec_p256_public(provider_key)
        self._provider_scopes = None if provider_scopes is None else list(provider_scopes)
        self._status_source = status_source
        self._trust_evidence_clock = trust_evidence_clock

    async def _status_token(self, delegation_id: str) -> dict[str, Any] | None:
        assert self._status_source is not None
        result = self._status_source(delegation_id)
        if inspect.isawaitable(result):
            result = await result
        if result is None:
            return None
        if not isinstance(result, dict):
            raise TypeError(
                f"status_source must return a status-token dict or None for {delegation_id}, "
                f"got {type(result).__name__}"
            )
        return result

    def _now(self, evidence: dict[str, Any]) -> float:
        if self._trust_evidence_clock and "now" in evidence:
            return float(evidence["now"])
        return time.time()

    async def verify(self, subject: Any, evidence: dict[str, Any]) -> ProofResult:
        # ---- (0) evidence presence — can we even attempt a check? -------------------
        chain = evidence.get("chain")
        if not isinstance(chain, list) or not chain:
            return ProofResult.not_verified(
                profile=self.profile_id,
                method=self._METHOD,
                reason="no delegation chain supplied",
            )
        # DoS guard: a legitimate delegation chain is short (a handful of hops). Reject an
        # absurdly long chain before doing per-hop signature verification.
        if len(chain) > self._MAX_CHAIN:
            return ProofResult.failed(
                profile=self.profile_id,
                method=self._METHOD,
                reason=f"delegation chain length {len(chain)} exceeds cap {self._MAX_CHAIN} (DoS guard)",
            )
        signatures = evidence.get("signatures")
        if not isinstance(signatures, dict):
            return ProofResult.not_verified(
                profile=self.profile_id,
                method=self._METHOD,
                reason="no signatures supplied for delegation chain",
            )
        provider_scopes = self._provider_scopes
        if provider_scopes is None:
            provider_scopes = evidence.get("provider_scopes")
        if not isinstance(provider_scopes, list):
            return ProofResult.not_verified(
                profile=self.profile_id,
                method=self._METHOD,
                reason="no provider_scopes supplied to anchor issuance coverage",
            )
        # Evidence-supplied `status_tokens` and `now` are the subject's claims; see the
        # class docstring. The clock is ours, and the status tokens come from our source.
        now_ts = self._now(evidence)
        now_dt = datetime.fromtimestamp(now_ts, tz=timezone.utc)

        # ---- (1) real signature check for every credential --------------------------
        for cred in chain:
            if not isinstance(cred, dict) or not cred.get("delegationId"):
                return ProofResult.failed(
                    profile=self.profile_id,
                    method=self._METHOD,
                    reason="malformed credential: delegationId empty",
                )
            did = cred["delegationId"]
            sig_entry = signatures.get(did)
            if not isinstance(sig_entry, dict) or "sig_b64" not in sig_entry or "signer_pubkey" not in sig_entry:
                # Cannot run crypto on this hop → honest unknown, not a rejection.
                return ProofResult.not_verified(
                    profile=self.profile_id,
                    method=self._METHOD,
                    reason=f"no signature material for credential {did}",
                )
            if not _verify_signature(cred, sig_entry["sig_b64"], sig_entry["signer_pubkey"]):
                return ProofResult.failed(
                    profile=self.profile_id,
                    method=self._METHOD,
                    reason=f"forged signature: JWS verification failed for credential {did}",
                )

        # ---- (1b) signed by a key with the authority to sign it ----------------------
        # The check above used the key the evidence names. It counts only if that key is
        # the provider's (root) or the one the parent delegated to (every later hop).
        unread_delegate: str | None = None
        for i, cred in enumerate(chain):
            did = cred["delegationId"]
            signer = load_ec_p256_public(signatures[did]["signer_pubkey"])
            if i == 0:
                if self._provider_key is not None and not _same_key(signer, self._provider_key):
                    return ProofResult.failed(
                        profile=self.profile_id,
                        method=self._METHOD,
                        reason=f"root credential {did} is not signed by the trusted provider",
                    )
                continue
            try:
                _validate_structure(chain[i - 1])
            except _ChainError as exc:
                return ProofResult.failed(
                    profile=self.profile_id, method=self._METHOD, reason=str(exc)
                )
            delegate = _delegate_key(chain[i - 1])
            if delegate is None:
                unread_delegate = unread_delegate or did
            elif not _same_key(signer, delegate):
                return ProofResult.failed(
                    profile=self.profile_id,
                    method=self._METHOD,
                    reason=f"credential {did} is not signed by its parent's subject",
                )

        # ---- (2) the verifier's own view of each hop's revocation status -------------
        status_tokens: dict[str, dict[str, Any]] | None = None
        if self._status_source is not None:
            status_tokens = {}
            for cred in chain:
                did = cred["delegationId"]
                tok = await self._status_token(did)
                if tok is not None:
                    status_tokens[did] = tok

        # ---- (3) ValidateChain rules (+ rule 5 when we have a status view) ----------
        try:
            _validate_chain(chain, provider_scopes, status_tokens, now_dt, now_ts)
        except _ChainError as exc:
            return ProofResult.failed(
                profile=self.profile_id,
                method=self._METHOD,
                reason=str(exc),
            )

        if status_tokens is None:
            # Everything we could check passed, but rule 5 (revocation) was not checked by
            # anything we control. The subject's own `status_tokens`, if any, are a claim.
            claimed = evidence.get("status_tokens")
            note = (
                "; evidence-supplied status_tokens were ignored as a self-assertion"
                if isinstance(claimed, dict) and claimed
                else ""
            )
            return ProofResult.not_verified(
                profile=self.profile_id,
                method=self._METHOD,
                reason=(
                    "status_unverified: no verifier-side status_source configured, so "
                    "revocation status (rule 5) could not be checked" + note
                ),
            )

        missing = [
            name
            for name, value in (
                ("provider_key", self._provider_key),
                ("provider_scopes", self._provider_scopes),
            )
            if value is None
        ]
        if missing:
            return ProofResult.not_verified(
                profile=self.profile_id,
                method=self._METHOD,
                reason=(
                    f"provider_unverified: no verifier-side {' or '.join(missing)} configured, so "
                    "the chain is not anchored in a provider this verifier trusts"
                ),
            )
        if unread_delegate is not None:
            return ProofResult.not_verified(
                profile=self.profile_id,
                method=self._METHOD,
                reason=(
                    f"delegate_key_unverified: the parent of credential {unread_delegate} names a "
                    "subject.did that is not a P-256 did:key, so its signer could not be checked"
                ),
            )

        root_id = chain[0]["delegationId"]
        return ProofResult.verified(
            profile=self.profile_id,
            method=self._METHOD,
            evidence_ref=f"deleg:{root_id}",
        )


__all__ = [
    "NandaDelegationProfile",
    "SCHEMA_VERSION",
    "StatusSource",
    "jcs_canonical",
    "scope_covers",
    "scope_subset",
    "sign_credential",
    "signer_pubkey_pem",
]

# Trust profiles (v0.4)

A **trust profile** is a pluggable adapter that verifies one kind of trust root and
normalizes the outcome to a single downstream vocabulary: `ProofResult`. Heterogeneous
sources onboard through their own profile and emerge with a proof block that means the same
thing everywhere.

Every profile obeys the **cryptographic honesty rule**: `VERIFIED` is emitted only after a
real signature / DNS / Merkle check (and only with an `evidence_ref` — enforced at
construction). When verification cannot truly run, the profile returns `NOT_VERIFIED(reason)`
— never a fabricated pass. A real check that rejects returns `FAILED(reason)`.

Profiles live in `sm_bridge.trust.<name>` and require the `[trust]` extra (they import
cryptography / cbor2 / dnspython / dns-aid lazily). The spine (`ProofResult`, `TrustProfile`,
`TrustRegistry`) is core-safe.

```python
from sm_bridge.trust import TrustRegistry
from sm_bridge.trust.ed25519_agentcard import Ed25519AgentCardProfile
from sm_bridge.trust.ans_scitt import AnsScittProfile

# root_source: tree_size -> the log's Merkle root as you know it, or None
registry = TrustRegistry([Ed25519AgentCardProfile(), AnsScittProfile(root_source=my_log_roots)])
result = await registry.verify("ed25519-agentcard", subject, evidence)
```

| profile_id | Trust root | Evidence inputs | VERIFIED means | Failure modes | Correspondence |
|---|---|---|---|---|---|
| `ed25519-agentcard` | The signing key of the agent card | `{payload, signature_b64, public_key}` | ed25519 signature over the JCS-canonical card verifies and the card states the subject's id (`id` or `_meta.agentfacts.id`) | tampered payload, wrong key, card for another agent → FAILED; missing key, or a card that states no id → NOT_VERIFIED | implements the NANDA Index agent-card signing contract (JCS canonicalization + ed25519) |
| `ans-scitt` | An ANS transparency-log receipt | `{receipt, public_key}` — plus a **verifier-side** `root_source` passed to the profile, not the evidence | COSE_Sign1 ES256 verifies AND the RFC 9162 proof reaches the root that `root_source` gives for the receipt's tree size | tampered payload/path, wrong key, detached payload, treeSize≤0, path of the wrong length, a root other than the log's → FAILED; no known root → NOT_VERIFIED `inclusion_unverified`, because the signature does not cover the receipt's own root | implements the ANS SCITT receipt contract (COSE_Sign1 + RFC 9162); guards degenerate treeSize-1 and producer-vs-issuer-key conflation |
| `ans-txt` | ANS `_ans` / `_ans-badge` DNS discovery records | `{host, vantages?, expected_url?}` | consistent, well-formed `_ans` + `_ans-badge` records, every one **DNSSEC-validated** (AD bit from the resolver), prove DNS control of the ANS records | split-horizon across vantages / expected-url mismatch → FAILED; unreachable/absent → NOT_VERIFIED; present but not DNSSEC-validated → NOT_VERIFIED `dnssec_not_validated` | implements the ANS `ANS_TXT` discovery profile. Asserts DNS control, not agent-receipt trust (that is `ans-scitt`). A plain TXT lookup is a claim, not a check |
| `dns-aid` | DNS-AID (IETF draft-mozleywilliams) SVCB + DNSSEC + DANE | `{fqdn, verify_dane_cert?}` | a DNSSEC-authenticated SVCB record (+ DANE when requested) | DNSSEC bogus / bad SVCB / DANE mismatch → FAILED; unsigned zone / no record / DANE requested but not performed → NOT_VERIFIED | **consumes the upstream `dns-aid` PyPI package** (`dns_aid.core.validator.verify`) — thin adapter, never forked |
| `jws-catalog` | A signed AI-Catalog (ARD / Cisco AGNTCY discovery) | `{entries, signature (detached JWS), jwks \| public_key}` | ES256 detached JWS verifies over the JCS-canonical entries | tampered entry (catalog hijack), wrong key → FAILED; missing pieces → NOT_VERIFIED | implements the AI-Catalog signed-catalog contract (ES256 detached JWS over RFC 8785 entries) |
| `nanda-delegation` | A domainless `did:key` delegation chain | `{chain, signatures}` — plus a **verifier-side** `provider_key`, `provider_scopes` and `status_source` passed to the profile, not the evidence | the root's **ES256 (P-256)** JWS verifies under the provider's key and every later hop's under the key its parent's `subject.did` names, scopes contain (no escalation), windows nest at the verifier's UTC clock, and the verifier's own `status_source` reports a fresh ACTIVE token per hop | scope escalation, over-depth, expired/non-nested window, revoked ancestor, stale token, forged sig, wrong signer → FAILED; no `status_source` → NOT_VERIFIED `status_unverified`; no provider key or scopes → NOT_VERIFIED `provider_unverified`; a delegate DID that is not a P-256 `did:key` → NOT_VERIFIED `delegate_key_unverified` | implements the delegation-chain model over ES256/P-256 detached JWS (subjects/signers as PEM, DER, JWK, or `did:key` P-256). Evidence-supplied `now`, `status_tokens` and `provider_scopes` are the subject's claims and never pass a chain; `trust_evidence_clock=True` (test-only) pins the clock for offline fixtures |

## The proof block

```python
class ProofResult(BaseModel):
    profile: str            # profile_id that produced this
    method: str             # e.g. "ed25519-jcs", "scitt-cose-merkle", "dns-aid-dnssec"
    status: ProofStatus     # VERIFIED | FAILED | NOT_VERIFIED
    verified_at: datetime
    evidence_ref: str | None # the artifact actually checked — MANDATORY when VERIFIED
    failure_reason: str | None
```

`ProofResult` is the typed value of `SmAgentFacts.proof`. A pre-v0.4 opaque `proof` dict is
accepted for back-compat but downgraded to `NOT_VERIFIED(legacy-unverified)` — a legacy
payload can never masquerade as verified.

A `VERIFIED` must carry a non-empty `evidence_ref` **and** a `method` that is a registered
verification method (`sm_bridge.trust.base.register_verification_method`; the in-tree
profiles' methods are pre-registered). An inbound record claiming `VERIFIED` via a method
this registry does not implement is downgraded to `NOT_VERIFIED(unregistered-method)`
rather than rejected (one record must not wedge a federation pull) or kept (that would
launder it).

**Construction is not a guard.** The invariant catches a VERIFIED with no evidence or an
unknown method name; it cannot tell whether the named check ran, and anything that can
call `ProofResult.verified` can register a name first. The guarantee that `VERIFIED`
means a real check is made by each profile's code and pinned by its tests — read a proof
block as that profile's statement, and trust it as far as you trust the profile.

## Adding a source

Write one adapter that satisfies the `TrustProfile` protocol (`profile_id` + `async verify`)
and register it. Consume an upstream library where a maintained one exists (as `dns-aid`
does); implement the published contract where only a specification exists. Never fork
upstream — keep a thin adapter.

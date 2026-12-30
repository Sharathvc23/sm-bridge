"""What a verdict or a merge rests on must come from the verifier, not from the evidence.

Each test drives a real check (ES256, Ed25519, RFC 9162) with input that is internally
consistent but chosen by the party being verified.
"""

from __future__ import annotations

import base64
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

from sm_bridge import (
    BindingStore,
    DeltaStore,
    FederationPoller,
    SmAgentFacts,
    WriteVerdict,
    create_binding_write_router,
    current_facts,
    default_slug,
    pull_deltas,
)
from sm_bridge.trust import ProofStatus
from sm_bridge.trust.ans_scitt import AnsScittProfile, rfc9162_root_from_proof
from sm_bridge.trust.delegation import NandaDelegationProfile
from sm_bridge.trust.dns_aid import DnsAidProfile
from sm_bridge.trust.ed25519_agentcard import Ed25519AgentCardProfile, canonicalize

from .test_federation import _delta, _facts
from .test_trust_ans_scitt import _build_receipt, _inclusion_path, _leaf, _mth, _Tree
from .test_trust_delegation import NOW, _cred, _sign, _token, did_key

# --------------------------------------------------------------------------------------
# nanda-delegation: the provider and every delegate are known keys
# --------------------------------------------------------------------------------------


def _key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def _chain(provider, alice, *, child_signer=None, child_scopes=("mail.send",)) -> dict[str, Any]:
    root = _cred("d-root", did_key(alice), ["mail"], issued=NOW - 100, expires=NOW + 1000,
                 max_depth=1, parent=None)
    child = _cred("d-child", did_key(_key()), list(child_scopes), issued=NOW - 50,
                  expires=NOW + 500, max_depth=0, parent="d-root", issuer_did=did_key(alice))
    return {
        "chain": [root, child],
        "signatures": {"d-root": _sign(root, provider),
                       "d-child": _sign(child, child_signer or alice)},
        "provider_scopes": ["mail"],
        "now": NOW,
    }


def _delegation(**kw) -> NandaDelegationProfile:
    return NandaDelegationProfile(
        status_source=lambda _d: _token(), trust_evidence_clock=True, **kw
    )


async def test_a_chain_from_the_known_provider_through_the_named_delegate_verifies():
    provider, alice = _key(), _key()
    profile = _delegation(provider_key=did_key(provider), provider_scopes=["mail"])
    out = await profile.verify(None, _chain(provider, alice))
    assert out.status is ProofStatus.VERIFIED, out.failure_reason


async def test_a_self_made_root_is_not_verified_without_a_known_provider():
    mallory = _key()
    out = await _delegation().verify(None, _chain(mallory, mallory))
    assert out.status is ProofStatus.NOT_VERIFIED
    assert out.failure_reason.startswith("provider_unverified")


async def test_a_self_made_root_is_failed_against_the_known_provider():
    mallory = _key()
    profile = _delegation(provider_key=did_key(_key()), provider_scopes=["mail"])
    out = await profile.verify(None, _chain(mallory, mallory))
    assert out.status is ProofStatus.FAILED
    assert "not signed by the trusted provider" in out.failure_reason


async def test_the_provider_scopes_are_the_verifiers_not_the_bundles():
    provider, alice = _key(), _key()
    profile = _delegation(provider_key=did_key(provider), provider_scopes=["calendar"])
    out = await profile.verify(None, _chain(provider, alice))  # the bundle claims "mail"
    assert out.status is ProofStatus.FAILED
    assert "scope escalation" in out.failure_reason


async def test_provider_key_without_provider_scopes_is_not_verified():
    provider, alice = _key(), _key()
    out = await _delegation(provider_key=did_key(provider)).verify(None, _chain(provider, alice))
    assert out.status is ProofStatus.NOT_VERIFIED
    assert "provider_scopes" in out.failure_reason


async def test_a_child_signed_by_anyone_but_the_delegate_is_failed():
    provider, alice, mallory = _key(), _key(), _key()
    profile = _delegation(provider_key=did_key(provider), provider_scopes=["mail"])
    out = await profile.verify(None, _chain(provider, alice, child_signer=mallory))
    assert out.status is ProofStatus.FAILED
    assert "not signed by its parent's subject" in out.failure_reason


@pytest.mark.parametrize("did", ["did:key:zAlice", "did:web:alice.example", "did:key:z0OIl",
                                 "did:key:z" + "1" * 100_000])
async def test_a_child_whose_delegate_key_cannot_be_read_is_not_verified(did):
    provider, alice = _key(), _key()
    bundle = _chain(provider, alice)
    bundle["chain"][0]["subject"]["did"] = did
    bundle["signatures"]["d-root"] = _sign(bundle["chain"][0], provider)
    profile = _delegation(provider_key=did_key(provider), provider_scopes=["mail"])
    out = await profile.verify(None, bundle)
    assert out.status is ProofStatus.NOT_VERIFIED
    assert out.failure_reason.startswith("delegate_key_unverified")


def test_an_unusable_provider_key_is_a_configuration_error():
    with pytest.raises(ValueError):
        NandaDelegationProfile(provider_key="not a key", provider_scopes=["mail"])


# --------------------------------------------------------------------------------------
# ans-scitt: the inclusion proof is unsigned, so its root must come from elsewhere
# --------------------------------------------------------------------------------------


def _pem(key) -> bytes:
    return key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)


async def test_a_signed_receipt_does_not_prove_inclusion_by_itself():
    key = _key()
    tree = _Tree(key, [b"a", b"b", b"c"], 1)
    out = await AnsScittProfile().verify(None, {"receipt": tree.receipt(), "public_key": _pem(key)})
    assert out.status is ProofStatus.NOT_VERIFIED
    assert out.failure_reason.startswith("inclusion_unverified")


async def test_a_forged_tree_around_a_signed_event_is_failed():
    # The event is genuinely signed. Whoever carries the receipt swaps in a tree of their
    # own: the unprotected header is outside the signature.
    key = _key()
    log = _Tree(key, [b"a", b"event", b"c"], 1)
    fake = [b"event", b"x", b"y"]
    receipt = _build_receipt(priv=key, payload=b"event", tree_size=3, leaf_index=0,
                             path=_inclusion_path(0, fake), root_hash=_mth(fake))
    profile = AnsScittProfile(root_source={3: log.root}.get)
    out = await profile.verify(None, {"receipt": receipt, "public_key": _pem(key)})
    assert out.status is ProofStatus.FAILED
    assert "does not match the log's root" in out.failure_reason
    good = await profile.verify(None, {"receipt": log.receipt(), "public_key": _pem(key)})
    assert good.status is ProofStatus.VERIFIED, good.failure_reason


async def test_a_tree_size_the_verifier_has_no_root_for_is_not_verified():
    key = _key()
    tree = _Tree(key, [b"a", b"b", b"c"], 1)

    async def source(_size: int) -> bytes | None:
        return None

    out = await AnsScittProfile(root_source=source).verify(
        None, {"receipt": tree.receipt(), "public_key": _pem(key)}
    )
    assert out.status is ProofStatus.NOT_VERIFIED
    assert out.failure_reason.startswith("inclusion_unverified")


async def test_evidence_cannot_supply_the_root():
    key = _key()
    tree = _Tree(key, [b"a", b"b", b"c"], 1)
    out = await AnsScittProfile().verify(
        None, {"receipt": tree.receipt(), "public_key": _pem(key), "root": tree.root}
    )
    assert out.status is ProofStatus.NOT_VERIFIED


def test_every_truncated_or_padded_path_is_refused():
    # Leaf 0 always ended with fn == 0, so a short path passed the walk (RFC 9162 tests sn).
    for size in range(1, 18):
        entries = [bytes([i]) for i in range(size)]
        for index in range(size):
            path = _inclusion_path(index, entries)
            leaf = _leaf(entries[index])
            assert rfc9162_root_from_proof(leaf, index, size, path) == _mth(entries)
            for cut in range(len(path)):
                with pytest.raises(ValueError, match="too short"):
                    rfc9162_root_from_proof(leaf, index, size, path[:cut])
            with pytest.raises(ValueError, match="too long"):
                rfc9162_root_from_proof(leaf, index, size, [*path, b"\x00" * 32])


# --------------------------------------------------------------------------------------
# dns-aid: DANE was asked for and could not be checked
# --------------------------------------------------------------------------------------


async def test_dane_requested_but_not_checked_is_not_verified():
    class Result:
        record_exists = svcb_valid = dnssec_valid = True
        dane_valid = None

    async def verifier(_fqdn, *, verify_dane_cert=False):
        return Result()

    evidence = {"fqdn": "a.example.com", "verify_dane_cert": True}
    out = await DnsAidProfile(verifier=verifier).verify(None, evidence)
    assert out.status is ProofStatus.NOT_VERIFIED
    assert "DANE" in out.failure_reason


# --------------------------------------------------------------------------------------
# ed25519-agentcard: the card is about the subject it is attached to
# --------------------------------------------------------------------------------------


async def _card_result(subject: Any, card: dict[str, Any]):
    key = Ed25519PrivateKey.generate()
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    sig = base64.b64encode(key.sign(canonicalize(card))).decode()
    return await Ed25519AgentCardProfile().verify(
        subject, {"payload": card, "signature_b64": sig, "public_key": raw}
    )


async def test_a_signed_card_for_another_agent_is_failed():
    facts = _facts("alice")
    out = await _card_result(facts, {"id": _facts("mallory").id})
    assert out.status is ProofStatus.FAILED
    assert "another agent" in out.failure_reason


@pytest.mark.parametrize("card", [
    {"name": "Alice"}, {"id": 7}, {"id": ""}, {"_meta": "x"}, {"_meta": {"agentfacts": []}},
])
async def test_a_card_that_names_no_agent_cannot_vouch_for_the_subject(card):
    out = await _card_result(_facts("alice"), card)
    assert out.status is ProofStatus.NOT_VERIFIED
    assert out.failure_reason.startswith("subject_unbound")


async def test_a_card_for_the_subject_verifies():
    facts = _facts("alice")
    for subject in (facts, facts.id, {"id": facts.id}):
        for card in ({"id": facts.id}, {"_meta": {"agentfacts": {"id": facts.id}}}):
            out = await _card_result(subject, card)
            assert out.status is ProofStatus.VERIFIED, out.failure_reason


async def test_a_card_that_names_two_agents_is_failed():
    facts = _facts("alice")
    card = {"id": facts.id, "_meta": {"agentfacts": {"id": _facts("mallory").id}}}
    assert (await _card_result(facts, card)).status is ProofStatus.FAILED


async def test_a_subject_with_no_id_is_not_verified():
    out = await _card_result(object(), {"id": "did:x:1"})
    assert out.status is ProofStatus.NOT_VERIFIED


# --------------------------------------------------------------------------------------
# catalog slugs
# --------------------------------------------------------------------------------------


def _named(ns: str, slug: str = "bank") -> SmAgentFacts:
    facts = _facts(slug)
    return facts.model_copy(update={"id": f"did:web:{ns}.example:agents:{slug}", "agent_name": ns})


def _shown(store: DeltaStore) -> dict[str, str]:
    return {slug: f.agent_name for slug, f in current_facts(store, default_slug).items()}


def test_a_later_agent_cannot_take_or_remove_a_held_slug():
    store = DeltaStore()
    store.add("upsert", _named("first"))
    store.add("upsert", _named("second"))
    assert _shown(store) == {"bank": "first"}
    store.add("upsert", _named("first"))  # an update must not cost the holder its place
    assert _shown(store) == {"bank": "first"}
    store.add("revoke", _named("second"))
    assert _shown(store) == {"bank": "first"}


def test_a_released_slug_goes_to_the_next_claimant_and_not_back():
    store = DeltaStore()
    store.add("upsert", _named("first"))
    store.add("upsert", _named("second"))
    store.add("delete", _named("first"))
    assert _shown(store) == {"bank": "second"}
    store.add("upsert", _named("first"))
    assert _shown(store) == {"bank": "second"}


def test_an_old_agent_cannot_rename_itself_onto_a_held_slug():
    store = DeltaStore()
    old = _named("old", "other")
    store.add("upsert", old)
    store.add("upsert", _named("holder"))
    store.add("upsert", old.model_copy(update={"handle": _named("holder").handle}))
    assert _shown(store) == {"bank": "holder"}


# --------------------------------------------------------------------------------------
# federation: a peer speaks only for the agents it introduced
# --------------------------------------------------------------------------------------


def _pull(store, peer, *deltas, since=0, **page):
    body = {"deltas": list(deltas), **page}
    return pull_deltas(peer, store, since, fetch=lambda _u: body)


@pytest.mark.parametrize("action", ["upsert", "delete", "revoke"])
def test_a_peer_cannot_change_a_local_agent(action):
    store = DeltaStore()
    store.add("upsert", _facts("local"))
    out = _pull(store, "https://peer.example", _delta(1, action, "local"), _delta(2, "upsert", "own"))
    assert out.applied == 1 and out.cursor == 2
    assert out.refused == (_facts("local").id,)
    assert set(current_facts(store, default_slug)) == {"local", "own"}
    assert len(store) == 2


def test_a_peer_cannot_change_another_peers_agent():
    store = DeltaStore()
    _pull(store, "https://a.example", _delta(1, "upsert", "x"))
    out = _pull(store, "https://b.example", _delta(1, "revoke", "x"))
    assert out.applied == 0 and out.refused == (_facts("x").id,)
    assert set(current_facts(store, default_slug)) == {"x"}
    # The peer that introduced it still can, on a later pull and with another URL spelling.
    assert _pull(store, "https://a.example/", _delta(2, "revoke", "x"), since=1).applied == 1
    assert current_facts(store, default_slug) == {}


def test_a_peer_cannot_bring_back_an_agent_revoked_here():
    store = DeltaStore()
    store.add("upsert", _facts("x"))
    store.add("revoke", _facts("x"))
    assert _pull(store, "https://a.example", _delta(1, "upsert", "x")).applied == 0
    assert current_facts(store, default_slug) == {}


def test_a_local_registration_takes_over_from_a_peer():
    store = DeltaStore()
    _pull(store, "https://a.example", _delta(1, "upsert", "x"))
    store.add("upsert", _facts("x"))
    assert _pull(store, "https://a.example", _delta(2, "revoke", "x"), since=1).applied == 0


def test_a_store_that_reloads_history_keeps_its_agents_and_origins():
    first = DeltaStore()
    first.add("upsert", _facts("local"))
    _pull(first, "https://a.example", _delta(1, "upsert", "x"))
    saved = first.snapshot()

    class Reloaded(DeltaStore):
        def snapshot(self):
            merged = {d.agent.id: d for d in [*saved, *super().snapshot()]}
            return sorted(merged.values(), key=lambda d: d.seq)

    # Without the saved origins nothing is known to belong to the peer: refuse.
    assert _pull(Reloaded(), "https://a.example", _delta(2, "upsert", "local")).applied == 0
    assert _pull(Reloaded(), "https://a.example", _delta(2, "upsert", "x")).applied == 0
    store = Reloaded()
    store.restore_origins(first.origins())
    assert _pull(store, "https://a.example", _delta(2, "upsert", "local")).applied == 0
    assert _pull(store, "https://a.example", _delta(2, "upsert", "x")).applied == 1


@pytest.mark.parametrize("next_seq", [5, 100, 0, -1, True, "101", None, 1.5])
def test_a_peer_whose_log_went_backwards_is_an_error(next_seq):
    with pytest.raises(ValueError, match="next_seq"):
        _pull(DeltaStore(), "https://a.example", since=100, next_seq=next_seq)


def test_a_next_seq_inside_the_returned_page_is_an_error():
    store = DeltaStore()
    with pytest.raises(ValueError, match="next_seq"):
        _pull(store, "https://a.example", _delta(1, "upsert", "x"), _delta(2, "upsert", "y"), next_seq=2)
    assert len(store) == 0


def test_a_poller_reports_a_peer_that_restarted_its_log():
    poller = FederationPoller("https://a.example", DeltaStore(), since=100,
                              fetch=lambda _u: {"deltas": [], "next_seq": 3})
    with pytest.raises(ValueError, match="next_seq"):
        poller.sync_once()
    assert poller.since == 100


def test_a_caught_up_peer_is_not_an_error():
    assert _pull(DeltaStore(), "https://a.example", since=100, next_seq=101).cursor == 100
    assert _pull(DeltaStore(), "https://a.example", next_seq=1).cursor == 0


def test_the_deltas_endpoint_does_not_tell_pollers_to_use_next_seq():
    from fastapi import FastAPI

    from sm_bridge import SmBridge
    from sm_bridge.models import SmAgentFactsDeltaResponse

    app = FastAPI()
    app.include_router(SmBridge(registry_id="r", provider_name="R", provider_url="https://r.example",
                                base_url="https://r.example").router)
    text = app.openapi()["paths"]["/nanda/deltas"]["get"]["description"]
    assert "last received" in text and "with the next_seq" not in text
    assert "query" not in SmAgentFactsDeltaResponse.model_fields["next_seq"].description


# --------------------------------------------------------------------------------------
# signed delta feed
# --------------------------------------------------------------------------------------


def test_a_genuine_feed_from_another_registry_is_refused():
    pytest.importorskip("sm_feed")
    from sm_arp import Identity

    from sm_bridge.feed import build_delta_feed, read_delta_feed

    store = DeltaStore()
    store.add("upsert", _facts("x"))
    wanted, other = Identity.from_seed(b"\x01" * 32), Identity.from_seed(b"\x02" * 32)
    at = "2026-07-01T00:00:00Z"
    page = build_delta_feed(store.since(0), other, generated_at=at)
    ok, reason, deltas, cursor = read_delta_feed(page, expected_feed_id=wanted.did)
    assert (ok, reason, deltas, cursor) == (False, "feed_id_not_expected", [], None)
    page = build_delta_feed(store.since(0), wanted, generated_at=at)
    ok, reason, deltas, cursor = read_delta_feed(page, expected_feed_id=wanted.did)
    assert ok and len(deltas) == 1, reason
    assert read_delta_feed(page, cursor=cursor, expected_feed_id=other.did)[0] is False


# --------------------------------------------------------------------------------------
# binding writes: a nonce is spent once, across restarts
# --------------------------------------------------------------------------------------


def _write_client(**kw) -> TestClient:
    from fastapi import FastAPI

    class Authenticator:
        def authenticate(self, payload, store_did, signature):
            return True

    class Authorizer:
        def authorize(self, grant, request, issued_at, store_did):
            return WriteVerdict("SATISFIED")

    app = FastAPI()
    app.include_router(create_binding_write_router(
        authorizer=Authorizer(), authenticator=Authenticator(), **kw))
    return TestClient(app)


_WRITE = {"grant": {"grant_id": "g"}, "op": "binding.update_target", "subject": "a@example.com",
          "issued_at": "2026-07-28T12:00:00Z", "nonce": "n1", "store_did": "did:key:zS",
          "store_signature": "s"}


def test_a_write_cannot_be_replayed_after_a_restart(tmp_path):
    from sm_bridge import SqliteNonceStore

    path = tmp_path / "nonces.db"
    assert _write_client(nonces=SqliteNonceStore(path)).post("/bindings/write", json=_WRITE).status_code == 200
    again = _write_client(nonces=SqliteNonceStore(path)).post("/bindings/write", json=_WRITE)
    assert again.status_code == 409 and again.json()["detail"]["reason"] == "nonce_replayed"
    other = _write_client(nonces=SqliteNonceStore(path)).post(
        "/bindings/write", json={**_WRITE, "store_did": "did:key:zOther"})
    assert other.status_code == 200


def test_a_nonce_store_that_fails_stops_the_write():
    class Broken:
        def use(self, store_did, nonce):
            raise OSError("disk full")

    store = BindingStore()
    client = _write_client(store=store, nonces=Broken())
    with pytest.raises(OSError):
        client.post("/bindings/write", json=_WRITE)
    assert store.get(_WRITE["subject"]) is None


def test_a_store_that_may_outlive_the_process_needs_a_nonce_store_that_does_too(tmp_path):
    from sm_bridge import SqliteNonceStore

    class Persistent(BindingStore):
        pass

    with pytest.raises(ValueError, match="nonces"):
        _write_client(store=Persistent())
    _write_client(store=Persistent(), nonces=SqliteNonceStore(tmp_path / "n.db"))


def test_concurrent_use_of_one_nonce_succeeds_once(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    from sm_bridge import MemoryNonceStore, SqliteNonceStore

    for nonces in (MemoryNonceStore(), SqliteNonceStore(tmp_path / "n.db")):
        with ThreadPoolExecutor(8) as pool:
            results = list(pool.map(lambda _i, n=nonces: n.use("did:key:zS", "n"), range(40)))
        assert results.count(True) == 1

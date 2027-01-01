import pytest
from agent_erasure.crypto import sigs
from agent_erasure.crypto.pprf import PPRF
from agent_erasure.crypto.lineage import LineageKeys
from agent_erasure.store.sqlite_store import SqliteStore
from agent_erasure.authority.service import Authority, AuthorityError
from agent_erasure.gateway.gateway import Gateway


def build():
    store = SqliteStore()
    auth = Authority()
    sk, pk = sigs.generate()
    auth.register_principal("alice", pk)
    gws = {n: Gateway(n, auth, store) for n in ("A", "B", "C")}
    return store, auth, sk, gws


def test_cross_agent_forget_and_corruption():
    store, auth, sk, gws = build()
    A, B, C = gws["A"], gws["B"], gws["C"]
    s1 = A.write(b"door code 74200", principal="alice")
    s2 = A.write(b"unrelated document")
    A.new_call(); A.read(s1); A.read(s2)
    r = A.write(b"summary of s1 and s2")
    A.send(r, "B")
    B.new_call(); B.read(r)
    f = B.write(b"fact derived from summary")
    B.send(f, "C")
    C.new_call(); C.read(f)
    p = C.write(b"plan derived from fact")
    A.new_call(); A.read(s2)
    g = A.write(b"fact from s2 only")

    assert C.read(p) == b"plan derived from fact"

    sig = sigs.sign(sk, b"forget:" + s1.to_bytes(8, "big"))
    result = auth.forget("alice", s1, sig)
    assert result["closure"] == {s1, r, f, p}
    assert set(result["acks"]) == {"A", "B", "C"}
    assert auth.ledger.verify(auth.public_key)

    # authorized agents can no longer read the closure
    for agent, tag in ((A, s1), (A, r), (B, f), (C, p)):
        with pytest.raises(AuthorityError):
            agent.read(tag)
    # unrelated objects are still readable
    assert A.read(s2) == b"unrelated document"
    assert A.read(g) == b"fact from s2 only"

    # corruption after forget: the attacker holds the storage dump, the lineage graph
    # and the punctured Authority state
    attacker = LineageKeys(PPRF.from_state(auth.keys.pprf.export_state()))
    pending = {t: store.get(t)[0] for t in store.all_tags()}
    while pending:
        for t, ps in list(pending.items()):
            if all(x in attacker.parents for x in ps):
                attacker.register(t, ps)
                del pending[t]
    for t in (s1, r, f, p):
        with pytest.raises(KeyError):
            attacker.key(t)
    attacker.key(s2)
    attacker.key(g)


def test_bad_forget_signature_rejected():
    store, auth, sk, gws = build()
    s = gws["A"].write(b"x", principal="alice")
    other_sk, _ = sigs.generate()
    bad = sigs.sign(other_sk, b"forget:" + s.to_bytes(8, "big"))
    with pytest.raises(AuthorityError):
        auth.forget("alice", s, bad)


def test_unauthorized_read_rejected():
    store, auth, sk, gws = build()
    s = gws["A"].write(b"secret")
    with pytest.raises(AuthorityError):
        gws["B"].read(s)
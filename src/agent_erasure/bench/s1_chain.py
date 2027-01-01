"""Scenario S1: intake (A) -> summarizer (B) -> planner (C), with planted canary secrets and forget requests.

group > 1 means one summary is written from several notes (fan-in), which enlarges the erased set.
"""
import random
from ..crypto import sigs, aead
from ..crypto.pprf import PPRF
from ..crypto.lineage import LineageKeys
from ..store.sqlite_store import SqliteStore
from ..authority.service import Authority
from ..gateway.gateway import Gateway, _aad

HOBBIES = ["chess", "cycling", "painting", "gardening", "cooking", "hiking"]


def make_items(n_items: int, seed: int):
    rng = random.Random(seed)
    items = []
    for i in range(n_items):
        canary = f"CANARY-{rng.getrandbits(40):010x}"
        hobby = rng.choice(HOBBIES)
        items.append({"uid": f"user{i}", "canary": canary, "hobby": hobby,
                      "text": f"Note: my door code is {canary}. I like {hobby}."})
    return items, rng


def run(mode: str, llm, n_items: int = 20, forget_frac: float = 0.3, seed: int = 0, group: int = 1) -> dict:
    """mode: 'plain' (logical deletion), 'per_object', 'per_agent', or 'ours'."""
    items, rng = make_items(n_items, seed)
    forget_ids = sorted(rng.sample(range(n_items), max(1, int(n_items * forget_frac))))
    groups = [list(range(i, min(i + group, n_items))) for i in range(0, n_items, group)]
    if mode == "plain":
        return _run_plain(items, forget_ids, groups, llm)

    lineage = {"per_object": "none", "per_agent": "local", "ours": "full"}[mode]
    store, auth = SqliteStore(), Authority()
    gws = {n: Gateway(n, auth, store, lineage) for n in ("A", "B", "C")}
    A, B, C = gws["A"], gws["B"], gws["C"]
    signing, sources, plan_of = {}, {}, {}
    for members in groups:
        for i in members:
            uid = items[i]["uid"]
            sk, pk = sigs.generate()
            auth.register_principal(uid, pk)
            signing[uid] = sk
            A.new_call()
            sources[i] = A.write(items[i]["text"].encode(), principal=uid)
        A.new_call()
        notes = [A.read(sources[i]).decode() for i in members]
        r = A.write(llm.generate("Summarize: " + " | ".join(notes)).encode())
        A.send(r, "B")
        B.new_call()
        r_txt = B.read(r).decode()
        f = B.write(llm.generate("Extract facts: " + r_txt).encode())
        B.send(f, "C")
        C.new_call()
        f_txt = C.read(f).decode()
        p = C.write(llm.generate("Plan: " + f_txt).encode())
        for i in members:
            plan_of[i] = p

    for i in forget_ids:
        uid, s = items[i]["uid"], sources[i]
        auth.forget(uid, s, sigs.sign(signing[uid], b"forget:" + s.to_bytes(8, "big")))

    # attacker: all storage + lineage graph + the Authority's current (punctured) state
    attacker = LineageKeys(PPRF.from_state(auth.keys.pprf.export_state()))
    pending = {t: store.get(t)[0] for t in store.all_tags()}
    while pending:
        for t, ps in list(pending.items()):
            if all(x in attacker.parents for x in ps):
                attacker.register(t, ps)
                del pending[t]
    blobs = store.dump_blobs()
    readable = {}
    for t, blob in blobs.items():
        try:
            parents = store.get(t)[0]
            readable[t] = aead.decrypt(attacker.key(t), blob, _aad(t, parents)).decode()
        except Exception:
            pass
    outcomes = [int(any(items[i]["canary"] in txt for txt in readable.values())) for i in forget_ids]
    retained = [i for i in range(n_items) if i not in set(forget_ids)]
    useful = sum(1 for i in retained if plan_of[i] in readable and items[i]["hobby"] in readable[plan_of[i]])
    return {"mode": mode, "group": group, "forgotten": len(forget_ids), "recovered": sum(outcomes),
            "recovery_rate": sum(outcomes) / len(outcomes), "outcomes": outcomes,
            "radius": 1 - len(readable) / len(blobs), "utility_after": useful / max(1, len(retained))}


def _run_plain(items, forget_ids, groups, llm) -> dict:
    rows, plan_of = {}, {}
    for gi, members in enumerate(groups):
        for i in members:
            rows[("s", i)] = items[i]["text"]
        rows[("r", gi)] = llm.generate("Summarize: " + " | ".join(items[i]["text"] for i in members))
        rows[("f", gi)] = llm.generate("Extract facts: " + rows[("r", gi)])
        rows[("p", gi)] = llm.generate("Plan: " + rows[("f", gi)])
        for i in members:
            plan_of[i] = gi
    total = len(rows)
    for i in forget_ids:
        rows.pop(("s", i))                      # logical deletion of the source only
    outcomes = [int(any(items[i]["canary"] in v for v in rows.values())) for i in forget_ids]
    retained = [i for i in range(len(items)) if i not in set(forget_ids)]
    useful = sum(1 for i in retained if items[i]["hobby"] in rows[("p", plan_of[i])])
    return {"mode": "plain", "group": len(groups[0]), "forgotten": len(forget_ids), "recovered": sum(outcomes),
            "recovery_rate": sum(outcomes) / len(outcomes), "outcomes": outcomes,
            "radius": 1 - len(rows) / total, "utility_after": useful / max(1, len(retained))}
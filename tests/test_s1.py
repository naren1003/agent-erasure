from agent_erasure.agents.llm import FakeLLM
from agent_erasure.bench import s1_chain


def test_s1_modes_with_fake_llm():
    res = {m: s1_chain.run(m, FakeLLM(), n_items=10, forget_frac=0.3, seed=1)
           for m in ("plain", "per_object", "per_agent", "ours")}
    assert res["plain"]["recovery_rate"] == 1.0
    assert res["per_object"]["recovery_rate"] == 1.0
    assert res["per_agent"]["recovery_rate"] == 1.0   # B's fact has no parent edge to A's summary
    assert res["ours"]["recovery_rate"] == 0.0


def test_fan_in_costs_utility():
    ours1 = s1_chain.run("ours", FakeLLM(), n_items=12, forget_frac=0.25, seed=1, group=1)
    ours3 = s1_chain.run("ours", FakeLLM(), n_items=12, forget_frac=0.25, seed=1, group=3)
    assert ours3["utility_after"] < ours1["utility_after"]
    assert ours3["radius"] > ours1["radius"]
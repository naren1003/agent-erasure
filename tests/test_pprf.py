import pytest 
from agent_erasure.crypto.pprf import PPRF 

def test_pprf_puncture(): 
  f = PPRF(b"s" * 32) 
  before = {t: f.evaluate(t) for t in (1, 2, 3, 2**63)} 
  f.puncture(2) 
  assert f.evaluate(1) == before[1] 
  assert f.evaluate(3) == before[3] 
  assert f.evaluate(2**63) == before[2**63] 
  with pytest.raises(KeyError): 
    f.evaluate(2) 
  f.puncture(2)  # puncturing twice is harmless 

def test_pprf_state_roundtrip(): 
  f = PPRF(b"s" * 32) 
  f.puncture(5) 
  g = PPRF.from_state(f.export_state()) 
  assert g.evaluate(6) == f.evaluate(6) 
  with pytest.raises(KeyError): 
    g.evaluate(5)
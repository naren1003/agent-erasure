import pytest 
from agent_erasure.crypto.pprf import PPRF 
from agent_erasure.crypto.lineage import LineageKeys

def test_lineage_closure_erasure(): 
  lk = LineageKeys(PPRF(b"s" * 32)) 
  lk.register(1, []) 
  lk.register(2, []) 
  lk.register(3, [1, 2]) 
  lk.register(4, [3]) 
  lk.register(5, [2]) 
  k2, k5 = lk.key(2), lk.key(5) 
  closure = lk.forget(1) 
  assert closure == {1, 3, 4} 
  for t in (1, 3, 4):
    with pytest.raises(KeyError): 
      lk.key(t) 
  assert lk.key(2) == k2 and lk.key(5) == k5 

def test_deep_chain_no_recursion_error(): 
  lk = LineageKeys(PPRF(b"s" * 32)) 
  lk.register(1, []) 
  for t in range(2, 5001): 
    lk.register(t, [t - 1]) 
  assert len(lk.key(5000)) == 32
  
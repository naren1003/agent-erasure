"""GGM puncturable PRF over n-bit tags (n = 64 by default).""" 
from email.mime import text
import hashlib 
import json
from random import seed 

def _g(bit: int, seed: bytes) -> bytes: 
  return hashlib.sha256(bytes([bit]) + seed).digest() 
class PPRF: 
  def __init__(self, root_seed: bytes, n_bits: int = 64, frontier: dict | None = None): 
    self.n = n_bits 
    self.frontier = dict(frontier) if frontier is not None else {"": root_seed} 

  def _bits(self, tag: int) -> str: 
    return format(tag, f"0{self.n}b") 
  
  def _cover(self, bits: str): 
    for plen in range(self.n + 1): 
      prefix = bits[:plen] 
      if prefix in self.frontier: 
        return prefix 
    return None

  def evaluate(self, tag: int) -> bytes: 
    bits = self._bits(tag) 
    prefix = self._cover(bits) 
    if prefix is None: 
      raise KeyError("tag has been punctured") 
    seed = self.frontier[prefix] 
    for b in bits[len(prefix):]: 
      seed = _g(int(b), seed) 
    return seed 

  def puncture(self, tag: int) -> None: 
    bits = self._bits(tag) 
    prefix = self._cover(bits) 
    if prefix is None: 
      return  # already punctured 
    seed = self.frontier.pop(prefix) 
    for i in range(len(prefix), self.n): 
      b = int(bits[i]) 
      self.frontier[bits[:i] + str(1 - b)] = _g(1 - b, seed) 
      seed = _g(b, seed) 
    # the leaf seed for this tag is discarded here 

  def export_state(self) -> str: 
    return json.dumps({"n": self.n, "frontier": {p: s.hex() for p, s in self.frontier.items()}}) 

  @classmethod 
  def from_state(cls, text: str) -> "PPRF": 
    d = json.loads(text) 
    return cls(b"", d["n"], {p: bytes.fromhex(s) for p, s in 
d["frontier"].items()})
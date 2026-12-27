"""Lineage key graph: the key of an object depends on the keys of its 
parents.""" 
from collections import deque
from inspect import stack
import queue 
from cryptography.hazmat.primitives import hashes 
from cryptography.hazmat.primitives.kdf.hkdf import HKDF 
from .pprf import PPRF 

def hkdf(ikm: bytes, info: bytes, length: int = 32) -> bytes: 
  return HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=info).derive(ikm) 

class LineageKeys:
  def __init__(self, pprf: PPRF): 
    self.pprf = pprf 
    self.parents: dict[int, list[int]] = {} 
    self.children: dict[int, list[int]] = {} 
    self._cache: dict[int, bytes] = {} 

  def register(self, tag: int, parents: list[int]) -> None: 
    if tag in self.parents: 
      raise ValueError("tag already registered") 
    for p in parents: 
      if p not in self.parents: 
        raise ValueError("unknown parent") 
    self.parents[tag] = sorted(parents) 
    for p in parents: 
      self.children.setdefault(p, []).append(tag) 

  def key(self, tag: int) -> bytes:
    stack = [tag] 
    while stack:
      t = stack[-1] 
      if t in self._cache: 
        stack.pop() 
        continue 
      missing = [p for p in self.parents[t] if p not in self._cache] 
      if missing: 
        stack.extend(missing) 
        continue 
      leaf = self.pprf.evaluate(t)  # raises KeyError if punctured 
      if not self.parents[t]:
        k = leaf
      else: 
        ikm = b"".join(self._cache[p] for p in self.parents[t]) + leaf
        k = hkdf(ikm, b"lf/lineage" + t.to_bytes(8, "big")) 
      self._cache[t] = k 
      stack.pop()
    return self._cache[tag]

  def closure(self, tags: list[int]) -> set[int]: 
    seen, queue = set(tags), deque(tags) 
    while queue: 
      t = queue.popleft() 
      for c in self.children.get(t, []): 
        if c not in seen: 
          seen.add(c) 
          queue.append(c) 
    return seen

  def forget(self, tag: int) -> set[int]: 
    closure = self.closure([tag]) 
    self.pprf.puncture(tag) 
    for t in closure: 
      self._cache.pop(t, None) 
    return closure
      
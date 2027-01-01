"""Hash-chained, signed forget ledger.""" 
import hashlib 
import json 
import time 
from ..crypto import sigs 

class Ledger: 
  def __init__(self, signing_key): 
    self.sk = signing_key 
    self.entries: list[dict] = [] 

  def append(self, kind: str, payload: dict) -> dict: 
    prev = self.entries[-1]["hash"] if self.entries else "0" * 64 
    body = {"kind": kind, "payload": payload, "time": time.time(), "prev": prev} 
    raw = json.dumps(body, sort_keys=True).encode() 
    entry = dict(body, hash=hashlib.sha256(raw).hexdigest(), sig=sigs.sign(self.sk, raw).hex()) 
    self.entries.append(entry) 
    return entry 

  def verify(self, public_key) -> bool: 
    prev = "0" * 64 
    for e in self.entries: 
      body = {k: e[k] for k in ("kind", "payload", "time", "prev")} 
      raw = json.dumps(body, sort_keys=True).encode() 
      if e["prev"] != prev or hashlib.sha256(raw).hexdigest() != e["hash"]: 
        return False 
      if not sigs.verify(public_key, bytes.fromhex(e["sig"]), raw): 
        return False 
      prev = e["hash"] 
      return True
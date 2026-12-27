"""Untrusted storage: ciphertexts, tags and parent lists in SQLite.""" 
import json 
import sqlite3 

class SqliteStore: 
  def __init__(self, path: str = ":memory:"): 
    self.db = sqlite3.connect(path) 
    self.db.execute( 
      "CREATE TABLE IF NOT EXISTS objects (" 
      "tag INTEGER PRIMARY KEY, parents TEXT NOT NULL, owner TEXT NOT NULL, blob BLOB NOT NULL)" 
    ) 
    self.db.commit() 

  def put(self, tag: int, parents: list[int], owner: str, blob: bytes) -> None: 
    # SQLite integers are signed 64-bit, so tags of 2**63 or more are shifted into the negative range 
    self.db.execute( 
      "INSERT INTO objects (tag, parents, owner, blob) VALUES (?, ?, ?, ?)", 
      (self._s(tag), json.dumps(parents), owner, blob) 
    ) 
    self.db.commit() 

  def get(self, tag: int):
    row = self.db.execute( 
      "SELECT parents, owner, blob FROM objects WHERE tag = ?", (self._s(tag),)
      ).fetchone() 
    if row is None: 
      raise KeyError(tag) 
    return json.loads(row[0]), row[1], row[2] 

  def all_tags(self) -> list[int]: 
    return [self._u(r[0]) for r in self.db.execute("SELECT tag FROM objects")] 
  
  def dump_blobs(self) -> dict[int, bytes]: 
    return {self._u(r[0]): r[1] for r in self.db.execute("SELECT tag, blob FROM objects")} 
  
  @staticmethod 
  def _s(tag: int) -> int: 
    return tag - (1 << 64) if tag >= (1 << 63) else tag 
  
  @staticmethod 
  def _u(value: int) -> int: 
    return value + (1 << 64) if value < 0 else value
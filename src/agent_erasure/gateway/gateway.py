"""Per-agent gateway: records lineage, requests keys, encrypts and decrypts. Never stores keys."""
import os
from ..crypto import aead


def _aad(tag: int, parents: list[int]) -> bytes:
    return tag.to_bytes(8, "big") + b"".join(p.to_bytes(8, "big") for p in sorted(parents))


class Gateway:
    def __init__(self, agent_id: str, authority, store, lineage_mode: str = "full"):
        self.lineage_mode = lineage_mode   # "full" (ours), "local" (per-agent baseline), "none" (per-object keys)
        self.agent_id = agent_id
        self.authority = authority
        self.store = store
        self.context: list[int] = []      # tags whose plaintext entered the current prompt
        self.wiped: set[int] = set()
        authority.register_gateway(agent_id, self)

    def new_call(self) -> None:
        self.context = []

    def read(self, tag: int) -> bytes:
        key = self.authority.request_key(self.agent_id, tag)   # ephemeral
        parents, _owner, blob = self.store.get(tag)
        plaintext = aead.decrypt(key, blob, _aad(tag, parents))
        del key
        if tag not in self.context:
            self.context.append(tag)
        return plaintext

    def write(self, content: bytes, principal: str | None = None) -> int:
        tag = int.from_bytes(os.urandom(8), "big")
        if self.lineage_mode == "full":
            parents = sorted(self.context)                     # sound rule: everything the prompt saw
        elif self.lineage_mode == "local":
            parents = sorted(t for t in self.context if self.store.get(t)[1] == self.agent_id)
        else:
            parents = []
        key = self.authority.register_object(self.agent_id, tag, parents, principal)
        blob = aead.encrypt(key, content, _aad(tag, parents))
        del key
        self.store.put(tag, parents, self.agent_id, blob)
        return tag

    def send(self, tag: int, to_agent: str) -> None:
        self.authority.grant(self.agent_id, to_agent, tag)

    def on_forget_notice(self, closure: list[int]) -> str:
        self.wiped.update(closure)
        self.context = [t for t in self.context if t not in set(closure)]
        return "ack"
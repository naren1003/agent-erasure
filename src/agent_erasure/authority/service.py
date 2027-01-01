"""Key Authority: holds the PPRF state, authorizes key requests, punctures on forget."""
import os
from ..crypto import sigs
from ..crypto.pprf import PPRF
from ..crypto.lineage import LineageKeys
from .ledger import Ledger


class AuthorityError(Exception):
    pass


class Authority:
    def __init__(self):
        self.keys = LineageKeys(PPRF(os.urandom(32)))
        self._sk, self.public_key = sigs.generate()
        self.ledger = Ledger(self._sk)
        self.owner: dict[int, str] = {}
        self.grants: set[tuple[str, int]] = set()
        self.principals: dict[str, object] = {}   # principal id -> Ed25519 public key
        self.source_principal: dict[int, str] = {}
        self.gateways: dict[str, object] = {}

    # ---- setup ----
    def register_principal(self, principal_id: str, public_key) -> None:
        self.principals[principal_id] = public_key

    def register_gateway(self, agent_id: str, gateway) -> None:
        self.gateways[agent_id] = gateway

    # ---- write path ----
    def register_object(self, agent_id: str, tag: int, parents: list[int], principal: str | None = None) -> bytes:
        for p in parents:
            if (agent_id, p) not in self.grants and self.owner.get(p) != agent_id:
                raise AuthorityError("agent did not have access to a parent it claims")
        self.keys.register(tag, parents)
        self.owner[tag] = agent_id
        if principal is not None:
            self.source_principal[tag] = principal
        return self.keys.key(tag)

    def grant(self, owner_agent: str, to_agent: str, tag: int) -> None:
        if self.owner.get(tag) != owner_agent:
            raise AuthorityError("only the owner can grant")
        self.grants.add((to_agent, tag))

    # ---- read path ----
    def request_key(self, agent_id: str, tag: int) -> bytes:
        if self.owner.get(tag) != agent_id and (agent_id, tag) not in self.grants:
            raise AuthorityError("not authorized")
        try:
            return self.keys.key(tag)
        except KeyError:
            raise AuthorityError("object has been forgotten")

    # ---- forget ----
    def forget(self, principal_id: str, tag: int, signature: bytes) -> dict:
        pk = self.principals.get(principal_id)
        message = b"forget:" + tag.to_bytes(8, "big")
        if pk is None or not sigs.verify(pk, signature, message):
            raise AuthorityError("bad forget signature")
        if self.source_principal.get(tag) != principal_id:
            raise AuthorityError("principal does not own this source")
        closure = self.keys.forget(tag)
        self.ledger.append("forget", {"tag": tag, "closure_size": len(closure)})
        acks = {}
        for agent_id, gw in self.gateways.items():
            acks[agent_id] = gw.on_forget_notice(sorted(closure))
            self.ledger.append("ack", {"agent": agent_id, "tag": tag})
        return {"closure": closure, "acks": acks}
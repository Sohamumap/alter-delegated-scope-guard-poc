"""Delegated scope guard: decides whether an AI agent may make an API call on a user's behalf.

Each call the agent wants to make is checked against the delegating user's own grant
(least privilege), routed to an approval queue when it is risky, and every decision is
written to a hash-chained audit log so tampering is detectable.
"""
import fnmatch, hashlib, json, time
from dataclasses import dataclass, field

ALLOW, DENY, APPROVE = "allow", "deny", "needs_approval"
WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


@dataclass
class Grant:
    user: str
    service: str
    scopes: list            # e.g. ["GET /repos/*", "POST /repos/*/issues"]
    max_amount: float = 0.0 # money-moving calls above this need approval
    expires_at: float = 0.0 # 0 means no expiry


@dataclass
class Call:
    agent: str
    on_behalf_of: str
    service: str
    method: str
    path: str
    amount: float = 0.0


@dataclass
class Policy:
    grants: list
    approval_paths: list = field(default_factory=lambda: ["DELETE *", "* /admin/*"])

    def _grant(self, call):
        for g in self.grants:
            if g.user == call.on_behalf_of and g.service == call.service:
                return g
        return None

    def decide(self, call, now=None):
        now = time.time() if now is None else now
        g = self._grant(call)
        if g is None:
            return DENY, "user has not delegated this service"
        if g.expires_at and now > g.expires_at:
            return DENY, "delegation expired"
        req = f"{call.method} {call.path}"
        if not any(fnmatch.fnmatch(req, s) for s in g.scopes):
            return DENY, f"outside the user's scopes: {req}"
        if any(fnmatch.fnmatch(req, p) for p in self.approval_paths):
            return APPROVE, "risky action: needs a human"
        if call.amount and call.amount > g.max_amount:
            return APPROVE, f"amount {call.amount} above limit {g.max_amount}"
        return ALLOW, "within scope"


class AuditLog:
    """Append-only log where each entry carries the hash of the previous one."""

    def __init__(self):
        self.entries = []

    def append(self, record):
        prev = self.entries[-1]["hash"] if self.entries else "0" * 64
        body = json.dumps(record, sort_keys=True)
        h = hashlib.sha256((prev + body).encode()).hexdigest()
        self.entries.append({"record": record, "prev": prev, "hash": h})
        return h

    def verify(self):
        prev = "0" * 64
        for i, e in enumerate(self.entries):
            body = json.dumps(e["record"], sort_keys=True)
            if e["prev"] != prev or hashlib.sha256((prev + body).encode()).hexdigest() != e["hash"]:
                return False, i
            prev = e["hash"]
        return True, None


class Gateway:
    def __init__(self, policy, log=None):
        self.policy, self.log, self.queue = policy, log or AuditLog(), []

    def submit(self, call, now=0.0):
        decision, why = self.policy.decide(call, now)
        if decision == APPROVE:
            self.queue.append(call)
        self.log.append({"agent": call.agent, "user": call.on_behalf_of, "req": f"{call.service} {call.method} {call.path}",
                         "amount": call.amount, "decision": decision, "why": why, "t": now})
        return decision, why

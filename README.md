# Delegated scope guard for AI agents

**An independent proof of concept for Alter, built by Soham Umap ([Narrator Systems](https://narrator.systems)).**

> I am not affiliated with Alter. I read your public site and launch post, worked out a problem I think you are likely to face as you grow, and built a small working answer to it. Everything here runs on made-up sample data. Nothing comes from your systems.

## What I understand you do

Alter gives AI agents secure, governed access to the APIs and tools a company already uses: a credential vault so agents never hold raw keys, a policy engine, human approvals for sensitive actions, and an audit trail that can feed a SIEM.

## The problem I think you face

When an agent acts for a person, the agent's own access is usually far wider than that person's. A support agent that can read every repository can be talked into deleting a branch the requesting user could never touch, and a billing agent can issue a refund far above what the user is allowed to approve. Security teams also need to trust the audit trail itself: if a log line can be edited after an incident, it proves nothing.

## What this proof of concept does

- Checks every proxied call against the delegating user's own grant (service, method and path patterns, expiry), so the agent never has more reach than the person it acts for.
- Sends risky calls (deletes, admin paths, money above the user's limit) to an approval queue instead of running them.
- Writes every decision to a hash-chained audit log, where editing any past entry breaks the chain and is caught by `verify()`.
- Runs as a small gateway object that a proxy can call before it injects the real credential.

## How it works

```mermaid
flowchart TD
    A[Agent wants to call an API for a user] --> B{Has the user delegated this service?}
    B -->|no or expired| X[DENY]
    B -->|yes| C{Request matches the user's scopes?}
    C -->|no| X
    C -->|yes| D{Delete, admin path or amount over limit?}
    D -->|yes| Q[Approval queue: a human decides]
    D -->|no| OK[ALLOW: proxy injects credential]
    X --> L[(Hash-chained audit log)]
    Q --> L
    OK --> L
    L --> V[verify: detect any edited entry]
```

## Architecture

```mermaid
flowchart LR
    AG[AI agent] --> GW[Gateway.submit]
    GW --> PO[Policy.decide]
    PO --> GR[(Per-user grants)]
    GW --> QU[Approval queue]
    GW --> AU[AuditLog with SHA-256 chain]
    AU --> SIEM[SIEM / compliance export]
    GW -->|allowed| PX[Credential proxy] --> API[Third-party API]
```

## Run it

Needs Python 3.10 or newer. No other packages are needed except `pytest` for the tests.

```bash
python3 demo.py          # runs the end-to-end demo on the sample data
python3 -m pytest -q     # runs the tests (7 passed)
```

## Demo output

```text
allow           maya  github  GET    /repos/acme/api                  within scope
allow           maya  github  POST   /repos/acme/api/issues           within scope
deny            maya  github  PUT    /repos/acme/api/settings         outside the user's scopes: PUT /repos/acme/api/settings
needs_approval  maya  github  DELETE /repos/acme/api/branches/old     risky action: needs a human
allow           maya  stripe  POST   /refunds                         within scope
needs_approval  maya  stripe  POST   /refunds                         amount 400 above limit 50
deny            omar  github  GET    /repos/acme/api                  delegation expired
deny            lee   slack   POST   /chat.postMessage                user has not delegated this service

Approval queue: 2 call(s) waiting for a human
Audit chain intact: True
After tampering with entry 4: intact=False, first bad entry=4
```

## What's in the repo

| File | What it does |
|---|---|
| `guard.py` | Grant, Policy, Gateway and the hash-chained AuditLog |
| `data/grants.json` | Made-up per-user delegations |
| `demo.py` | Runs eight agent calls through the guard and shows tamper detection |
| `tests/` | Tests for scope matching, expiry, approvals, limits and the audit chain |

## What I inferred, and the limits

I inferred this from Alter's public description of its vault, policy engine, approvals and audit trail. I don't know how your policies are expressed today, so the glob-style scopes here are a stand-in for whatever your policy language is. The users, services and paths are invented.

This is a starting point, sized to show the approach in an afternoon's read, not a finished product. In a real engagement I would build it against your actual stack, data and edge cases.

## Work with me

I'm Soham Umap, founder of [Narrator Systems](https://narrator.systems). I build practical AI agents and automation, and I'd be glad to take this further with your team, whether that means hardening this idea, building something adjacent, or a written review of where your product could improve.

- Website: [narrator.systems](https://narrator.systems)
- GitHub: [@Sohamumap](https://github.com/Sohamumap)

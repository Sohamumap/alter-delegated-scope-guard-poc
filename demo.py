import json
from guard import Grant, Call, Policy, Gateway

grants = [Grant(**g) for g in json.load(open("data/grants.json"))]
gw = Gateway(Policy(grants))
calls = [
    Call("support-bot", "maya", "github", "GET", "/repos/acme/api"),
    Call("support-bot", "maya", "github", "POST", "/repos/acme/api/issues"),
    Call("support-bot", "maya", "github", "PUT", "/repos/acme/api/settings"),
    Call("support-bot", "maya", "github", "DELETE", "/repos/acme/api/branches/old"),
    Call("billing-bot", "maya", "stripe", "POST", "/refunds", amount=20),
    Call("billing-bot", "maya", "stripe", "POST", "/refunds", amount=400),
    Call("support-bot", "omar", "github", "GET", "/repos/acme/api"),
    Call("support-bot", "lee", "slack", "POST", "/chat.postMessage"),
]
for c in calls:
    d, why = gw.submit(c, now=2000)
    print(f"{d:15} {c.on_behalf_of:5} {c.service:7} {c.method:6} {c.path:32} {why}")
print(f"\nApproval queue: {len(gw.queue)} call(s) waiting for a human")
print("Audit chain intact:", gw.log.verify()[0])
gw.log.entries[4]["record"]["amount"] = 2  # someone edits the log after the fact
ok, at = gw.log.verify()
print(f"After tampering with entry 4: intact={ok}, first bad entry={at}")

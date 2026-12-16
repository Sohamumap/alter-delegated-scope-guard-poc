from guard import Grant, Call, Policy, Gateway, ALLOW, DENY, APPROVE

P = Policy([Grant("maya", "github", ["GET /repos/*", "DELETE /repos/*"]),
            Grant("maya", "stripe", ["POST /refunds"], max_amount=50),
            Grant("omar", "github", ["GET /repos/*"], expires_at=10)])

def test_in_scope_allowed():
    assert P.decide(Call("a", "maya", "github", "GET", "/repos/x"), 0)[0] == ALLOW

def test_out_of_scope_denied():
    assert P.decide(Call("a", "maya", "github", "PUT", "/repos/x"), 0)[0] == DENY

def test_no_grant_denied():
    assert P.decide(Call("a", "lee", "github", "GET", "/repos/x"), 0)[0] == DENY

def test_expired_denied():
    assert P.decide(Call("a", "omar", "github", "GET", "/repos/x"), 11)[1] == "delegation expired"

def test_delete_needs_approval():
    assert P.decide(Call("a", "maya", "github", "DELETE", "/repos/x"), 0)[0] == APPROVE

def test_amount_over_limit_needs_approval():
    assert P.decide(Call("a", "maya", "stripe", "POST", "/refunds", 51), 0)[0] == APPROVE
    assert P.decide(Call("a", "maya", "stripe", "POST", "/refunds", 49), 0)[0] == ALLOW

def test_audit_chain_detects_tamper():
    gw = Gateway(P)
    for i in range(3):
        gw.submit(Call("a", "maya", "github", "GET", f"/repos/{i}"))
    assert gw.log.verify() == (True, None)
    gw.log.entries[1]["record"]["decision"] = "deny"
    assert gw.log.verify() == (False, 1)

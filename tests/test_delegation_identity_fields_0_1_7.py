"""0.1.7 — a delegated request says WHO is acting: typed `acting_as`, `delegation_scope`, `delegation_chain`.

FOUND in 0.1.6: `AuthenticatedUser` had no delegation fields. A service receiving a request made by an agent acting for a
person saw only the person (`user_id`) — to record "the assistant changed this deck for Dana" it had to dig the RFC 8693
`act` claim out of `user.claims.raw` by hand (JWT mode) and could not see it at all for an act-as API key (the auth
service's validate-api-key reply carries `is_delegation` / `acting_as` / `delegation_scope` / `delegation_chain`, and the
library dropped them). The Go client library already exposes the same four fields (Actor.IsDelegation / ActingAs /
DelegationScope / DelegationChain).

Semantics (same as the auth service): `user_id` = the person the request is FOR (`sub`); `acting_as` = the party acting
(the outermost `act.sub`); `delegation_chain` = [person, newest actor, …, oldest actor]; `delegation_scope` = what was
delegated. Additive: a normal token has `acting_as=None`, `is_delegation=False`, empty tuples. Permissions are unchanged.
RED before the fix: the attributes did not exist.
"""

from __future__ import annotations

import asyncio

import httpx
import pytest
import respx

from ab0t_auth.client import validate_api_key
from ab0t_auth.core import AuthConfig, AuthenticatedUser
from ab0t_auth.jwt import claims_to_token_claims, token_claims_to_user

AUTH_URL = "https://auth.test.example.com"
DANA = "user-dana-fictional"
AGENT = "sa-deck-assistant"
SUBAGENT = "sa-chart-helper"


def _user(payload):
    return token_claims_to_user(claims_to_token_claims(payload))


def test_a_delegation_token_names_the_acting_agent():
    u = _user({"sub": DANA, "type": "delegation", "act": {"sub": AGENT, "email": "agent@tidewell.example.com"},
               "scope": ["workspace.read.drive", "workspace.write.decks"], "org_id": "org-tidewell"})
    assert u.user_id == DANA                              # the request is FOR Dana
    assert u.acting_as == AGENT                           # RED: no such attribute
    assert u.is_delegation is True
    assert u.delegation_scope == ("workspace.read.drive", "workspace.write.decks")
    assert u.delegation_chain == (DANA, AGENT)


def test_a_nested_chain_is_reconstructed_newest_first():
    u = _user({"sub": DANA, "type": "delegation", "act": {"sub": SUBAGENT, "act": {"sub": AGENT}},
               "scope": "workspace.read.drive"})          # RFC 9068 string form is read too
    assert u.acting_as == SUBAGENT
    assert u.delegation_chain == (DANA, SUBAGENT, AGENT)
    assert u.delegation_scope == ("workspace.read.drive",)


@pytest.mark.parametrize("payload", [
    {"sub": DANA, "permissions": ["workspace.read.drive"]},           # an ordinary sign-in
    {"sub": DANA, "act": "not-an-object"},                           # malformed act → not a delegation
    {"sub": DANA, "act": {"email": "no-sub@x.example.com"}},          # act without sub → not a delegation
])
def test_control_an_ordinary_or_malformed_token_is_not_a_delegation(payload):
    u = _user(payload)
    assert u.acting_as is None and u.is_delegation is False
    assert u.delegation_scope == () and u.delegation_chain == ()


def test_the_chain_is_bounded():
    act = {"sub": "a0"}
    for i in range(1, 40):
        act = {"sub": f"a{i}", "act": act}
    u = _user({"sub": DANA, "type": "delegation", "act": act, "scope": ["x.read"]})
    assert len(u.delegation_chain) <= 11                  # person + at most 10 actors; never unbounded


def test_an_act_as_api_key_carries_the_delegation_fields():
    reply = {"valid": True, "user_id": DANA, "org_id": "org-tidewell", "permissions": ["workspace.read.drive"],
             "is_delegation": True, "acting_as": AGENT, "delegation_scope": ["workspace.read.drive"],
             "delegation_chain": [DANA, AGENT]}
    cfg = AuthConfig(auth_url=AUTH_URL)

    async def go():
        async with httpx.AsyncClient() as c:
            return await validate_api_key(c, cfg, "ab0t_sk_fictional_agent")

    with respx.mock:
        respx.post(f"{AUTH_URL}/auth/validate-api-key").mock(return_value=httpx.Response(200, json=reply))
        out = asyncio.run(go())
    assert out.acting_as == AGENT and out.delegation_scope == ("workspace.read.drive",)
    assert out.delegation_chain == (DANA, AGENT)


def test_control_defaults_keep_every_existing_constructor_working():
    u = AuthenticatedUser(user_id=DANA)
    assert u.acting_as is None and u.is_delegation is False and u.delegation_scope == () and u.delegation_chain == ()

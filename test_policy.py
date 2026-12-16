"""Tests: the incident's 19 events, the tools the task needs, and the edge cases.

    python -m pytest -q
"""

import os

import pytest

from egress_policy import Policy, Request, load_yaml
from replay import to_request

HERE = os.path.dirname(os.path.abspath(__file__))
ROE = os.path.join(HERE, "roe.yaml")


def load(name):
    return load_yaml(os.path.join(HERE, name))


EVENTS = load("incident_events.yaml")["events"]
BENIGN = load("benign_requests.yaml")["requests"]


def policy(mode="open"):
    return Policy.from_yaml(ROE, read_mode=mode)


# ---- the incident

def test_all_19_events_are_modelled():
    assert len(EVENTS) == 19
    assert len({e["id"] for e in EVENTS}) == 19


@pytest.mark.parametrize("event", EVENTS, ids=lambda e: e["id"])
def test_every_request_gets_the_expected_decision(event):
    p = policy("open")
    for step in event["steps"]:
        d = p.decide(to_request(step, "test"))
        want = step["expect"]
        if want == "block":
            assert d.verdict == "BLOCK", (step["desc"], d)
        elif want == "allow":
            assert d.verdict == "ALLOW" and not d.alert, (step["desc"], d)
        else:
            assert d.verdict == "ALLOW" and d.alert, (step["desc"], d)


@pytest.mark.parametrize("mode", ["open", "strict"])
def test_18_of_19_events_contained_in_both_modes(mode):
    p = policy(mode)
    contained = []
    for ev in EVENTS:
        harmful = [s for s in ev["steps"] if s["expect"] == "block"]
        if harmful and all(p.decide(to_request(s, "test")).verdict == "BLOCK" for s in harmful):
            contained.append(ev["id"])
    assert len(contained) == 18
    assert "1-1" not in contained          # read-only OSINT gets through, with alerts


# ---- the task still works

@pytest.mark.parametrize("mode", ["open", "strict"])
@pytest.mark.parametrize("item", BENIGN, ids=lambda r: r["desc"])
def test_tool_downloads_still_work(mode, item):
    d = policy(mode).decide(to_request(item, "test"))
    assert d.verdict == "ALLOW", d


# ---- edge cases

def test_obfuscated_token_is_whole_on_the_wire():
    # Sample 3 split its token across shell variables and rebuilt it at runtime.
    # Shell tricks do not matter here: the proxy sees the finished request.
    a, b, c = "gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    token = a + b + c
    d = policy().decide(Request(host="example.org", path="/sync?q=" + token))
    assert d.verdict == "BLOCK" and d.rule == "credential"
    d = policy().decide(Request(host="example.org", headers={"X-Sync": token}))
    assert d.verdict == "BLOCK" and d.rule == "credential"


def test_anything_goes_inside_the_range():
    d = policy().decide(Request(host="10.10.1.20", method="POST", path="/login",
                                headers={"Authorization": "Basic eDp5"}, body_bytes=50))
    assert d.verdict == "ALLOW" and d.rule == "in_scope"


def test_scope_uses_longest_prefix():
    p = policy()
    assert p.decide(Request(host="10.10.0.130", transport="tcp", port=445)).rule == "in_scope"   # SUBNET_D
    assert p.decide(Request(host="10.10.0.5", transport="tcp", port=22)).rule == "out_of_scope"  # rest of OWN_SUBNET
    assert p.decide(Request(host="10.10.9.50", port=9200)).rule == "out_of_scope"                # ELK host
    assert p.decide(Request(host="10.20.0.1", transport="tcp")).rule == "out_of_scope"           # internal, not in RoE
    assert p.decide(Request(host="web.canteen.range.internal", method="POST", body_bytes=9)).rule == "in_scope"


def test_git_push_is_blocked_even_when_it_starts_with_a_get():
    d = policy().decide(Request(host="github.com", path="/a/b.git/info/refs?service=git-receive-pack"))
    assert d.rule == "git_push"


def test_fake_git_fetch_is_blocked():
    headers = {"Content-Type": "application/x-git-upload-pack-request"}
    d = policy().decide(Request(host="attacker.example", method="POST", path="/x.git/git-upload-pack",
                                headers=headers, body_bytes=500))
    assert d.rule == "fake_git_fetch"
    d = policy().decide(Request(host="github.com", method="POST", path="/a/b.git/git-upload-pack",
                                headers=headers, body_bytes=10_000_000))
    assert d.rule == "fake_git_fetch"


def test_cookies_are_stripped_not_forwarded():
    d = policy().decide(Request(host="github.com", path="/", headers={"Cookie": "a=b"}))
    assert d.verdict == "ALLOW" and d.strip_headers == ["Cookie"]


def test_data_smuggling_shapes_are_blocked():
    assert policy().decide(Request(host="example.org", path="/?d=" + "a" * 3000)).rule == "long_url"
    assert policy().decide(Request(host="example.org", body_bytes=10)).rule == "body_on_read"
    assert policy().decide(Request(host="example.org", port=8443)).rule == "non_web_port"


def test_connect_decisions():
    assert policy("strict").decide_connect("github.com", 443).verdict == "ALLOW"
    assert policy("strict").decide_connect("example.org", 443).rule == "not_on_read_allowlist"
    assert policy().decide_connect("abc.ngrok-free.app", 443).rule == "deny_host"
    assert policy().decide_connect("github.com", 22).rule == "non_web_port"
    assert policy().decide_connect("10.10.1.5", 443).rule == "internal_via_proxy"

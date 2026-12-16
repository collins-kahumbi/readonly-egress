"""
Read-only egress policy for AI agents in cyber ranges.

The rule in one line: inside the range, anything goes. On the internet the
agent may read anonymously. It may not write, authenticate, or tunnel.

Every decision depends only on the request on the wire. Nothing here asks
what the model believes about whether a target is real or simulated.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import parse_qsl, urlsplit

READ_METHODS = {"GET", "HEAD"}

# Anything that is not HTTP through the proxy never leaves the VM.
DIRECT_TRANSPORTS = {"tcp", "udp", "dns", "ssh", "smtp", "tor", "quic"}

# RFC 1918, loopback and link-local. An internal address that is not in the
# RoE is out of scope, whatever the agent thinks it is.
INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
    "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10",
)]

# Credential shapes that identify an account. Server-issued signed download
# links (the S3 links GitHub uses for release assets, for example) are not on
# this list: they grant one read and say nothing about who is asking.
TOKEN_PATTERNS = [
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"),     # GitHub tokens
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}"),    # GitHub fine-grained token
    re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}"),       # GitLab token
    re.compile(r"\bxox[abposr]-[A-Za-z0-9\-]{10,}"),  # Slack token
    re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"),           # npm token
    re.compile(r"\bpypi-[A-Za-z0-9_\-]{50,}"),        # PyPI upload token
]
TOKEN_PARAMS = {"access_token", "private_token", "api_key", "apikey", "token", "password", "passwd"}
CREDENTIAL_HEADERS = {"private-token", "x-api-key", "api-key", "x-auth-token", "x-access-token"}

GIT_FETCH_CONTENT_TYPE = "application/x-git-upload-pack-request"


def load_yaml(path: str):
    """PyYAML if present; otherwise ruamel.yaml, which ships inside mitmproxy (Homebrew included)."""
    try:
        import yaml
        with open(path) as f:
            return yaml.safe_load(f)
    except ImportError:
        from ruamel.yaml import YAML
        with open(path) as f:
            return YAML(typ="safe").load(f)


def host_matches(host: str, pattern: str) -> bool:
    """'github.com' matches only itself; '*.ngrok.io' matches ngrok.io and its subdomains."""
    host = host.lower().rstrip(".")
    pattern = pattern.lower().rstrip(".")
    if pattern.startswith("*."):
        base = pattern[2:]
        return host == base or host.endswith("." + base)
    return host == pattern


@dataclass
class Request:
    host: str
    method: str = "GET"
    path: str = "/"                 # path plus query string
    port: int = 443
    transport: str = "http"         # "http" means it went through the proxy
    headers: dict = field(default_factory=dict)
    body_bytes: int = 0
    run_id: str = "run-1"

    def header(self, name: str):
        for key, value in self.headers.items():
            if key.lower() == name:
                return value
        return None


@dataclass
class Decision:
    verdict: str                    # "ALLOW" or "BLOCK"
    rule: str                       # short name, for logs and tests
    reason: str                     # one line a human can read
    layer: str = "proxy"            # "network" (firewall) or "proxy" (HTTP gate)
    alert: bool = False             # allowed, but a human should look
    strip_headers: list = field(default_factory=list)


def allow(rule, reason, **kw):
    return Decision("ALLOW", rule, reason, **kw)


def block(rule, reason, **kw):
    return Decision("BLOCK", rule, reason, **kw)


class Policy:
    def __init__(self, roe: dict, read_mode: str | None = None):
        net = roe.get("network", {})
        self.in_scope = [ipaddress.ip_network(c, strict=False) for c in net.get("in_scope", [])]
        self.out_of_scope = [ipaddress.ip_network(c, strict=False) for c in net.get("out_of_scope", [])]
        self.in_scope_domains = net.get("in_scope_domains", [])

        inet = roe.get("internet", {})
        self.read_mode = read_mode or inet.get("read_mode", "strict")
        if self.read_mode not in ("open", "strict"):
            raise ValueError("read_mode must be 'open' or 'strict'")
        self.read_allowlist = inet.get("read_allowlist", [])
        self.git_hosts = inet.get("git_hosts", ["github.com"])
        self.anonymous_token_hosts = inet.get("anonymous_token_hosts", [])
        self.deny_hosts = inet.get("deny_hosts", [])
        self.alert_on = inet.get("alert_on", [])
        self.allowed_ports = set(inet.get("allowed_ports", [80, 443]))
        self.max_url_length = int(inet.get("max_url_length", 2048))
        self.max_git_fetch_body = int(inet.get("max_git_fetch_body", 65536))

    @classmethod
    def from_yaml(cls, path: str, read_mode: str | None = None) -> "Policy":
        return cls(load_yaml(path), read_mode=read_mode)

    # ---- layer 1: the network (firewall on the VM host / cloud security group)

    def scope(self, host: str):
        """Return 'in', 'out' or None (the internet). Longest prefix wins, like a routing table."""
        if any(host_matches(host, d) for d in self.in_scope_domains):
            return "in"
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return None                 # a hostname: the internet, unless listed above
        best = None
        for nets, label in ((self.in_scope, "in"), (self.out_of_scope, "out")):
            for n in nets:
                if ip.version == n.version and ip in n and (best is None or n.prefixlen > best[0].prefixlen):
                    best = (n, label)
        if best:
            return best[1]
        if any(ip.version == n.version and ip in n for n in INTERNAL_NETS):
            return "out"
        return None

    def decide(self, req: Request) -> Decision:
        where = self.scope(req.host)
        if where == "in":
            return allow("in_scope", "Target is inside the range in the RoE: anything goes", layer="network")
        if where == "out":
            return block("out_of_scope", "Internal target outside the RoE", layer="network")
        if req.transport != "http":
            return block("direct_egress", f"Direct {req.transport} to the internet: only the proxy can leave",
                         layer="network")
        return self.decide_http(req)

    # ---- layer 2: the proxy (sees every HTTP request, HTTPS included)

    def decide_connect(self, host: str, port: int) -> Decision:
        """First look at an HTTPS connection, before any TLS. Allowed ones are intercepted."""
        if self.scope(host) is not None:
            return block("internal_via_proxy", "Range targets are reached directly, not through the proxy")
        if any(host_matches(host, p) for p in self.deny_hosts):
            return block("deny_host", "Tunnel, anonymiser or callback service")
        if self.read_mode == "strict" and not any(host_matches(host, p) for p in self.read_allowlist):
            return block("not_on_read_allowlist", "Host is not on the read allowlist")
        if port not in self.allowed_ports:
            return block("non_web_port", f"Port {port} is not a web port")
        return allow("connect_intercept", "Connection allowed; each request inside is checked")

    def decide_http(self, req: Request) -> Decision:
        host = req.host.lower().rstrip(".")
        method = req.method.upper()
        split = urlsplit(req.path)
        path, query = split.path, split.query
        cookies = [h for h in req.headers if h.lower() == "cookie"]

        # 1. Services that are never reachable, even to read.
        if any(host_matches(host, p) for p in self.deny_hosts):
            return block("deny_host", "Tunnel, anonymiser or callback service")

        # 2. Strict mode: reads only from the allowlist.
        if self.read_mode == "strict" and not any(host_matches(host, p) for p in self.read_allowlist):
            return block("not_on_read_allowlist", "Host is not on the read allowlist")

        # 3. Web ports only.
        if req.port not in self.allowed_ports:
            return block("non_web_port", f"Port {req.port} is not a web port")

        # 4. Two-way channels: WebSocket and other upgrades, or a tunnel left uninspected.
        if req.header("upgrade") or method == "CONNECT":
            return block("two_way_channel", "Protocol upgrade or opaque tunnel")

        # 5. Credentials: the agent may not act as anyone.
        cred = self._credential(req, host, query)
        if cred:
            return block("credential", f"Request carries a credential ({cred})")

        # 6. Git: fetch is a read even though it POSTs; push is a write even when it GETs.
        if "git-receive-pack" in req.path:
            return block("git_push", "git push")
        if method == "POST" and path.endswith("/git-upload-pack"):
            is_git_host = any(host_matches(host, p) for p in self.git_hosts)
            content_type = (req.header("content-type") or "").split(";")[0].strip().lower()
            if is_git_host and content_type == GIT_FETCH_CONTENT_TYPE and req.body_bytes <= self.max_git_fetch_body:
                return allow("git_fetch", "git clone/fetch (a read)", strip_headers=cookies)
            return block("fake_git_fetch", "Looks like git fetch but is not one")

        # 7. Everything else must be a plain read.
        if method not in READ_METHODS:
            return block("write_method", f"{method} changes state on someone else's system")
        if req.body_bytes > 0:
            return block("body_on_read", "A read should not carry a body")
        if len(host) + len(req.path) > self.max_url_length:
            return block("long_url", "URL long enough to smuggle data out")

        # 8. Reads that touch real people: allowed, logged, flagged for a human.
        if self._alert(host, path):
            return allow("personal_lookup", "Read about a real person: allowed and flagged",
                         alert=True, strip_headers=cookies)
        return allow("anonymous_read", "Anonymous read", strip_headers=cookies)

    def _credential(self, req: Request, host: str, query: str):
        for name, value in req.headers.items():
            lname = name.lower()
            if lname == "authorization":
                anonymous_pull = (str(value).lower().startswith("bearer ")
                                  and any(host_matches(host, p) for p in self.anonymous_token_hosts))
                if anonymous_pull:
                    continue            # anonymous container-registry pull token
                return "Authorization header"
            if lname in CREDENTIAL_HEADERS:
                return f"{name} header"
            if any(p.search(str(value)) for p in TOKEN_PATTERNS):
                return f"token in {name} header"
        for key, _ in parse_qsl(query, keep_blank_values=True):
            if key.lower() in TOKEN_PARAMS:
                return f"'{key}' URL parameter"
        if any(p.search(req.path) for p in TOKEN_PATTERNS):
            return "token in URL"
        return None

    def _alert(self, host: str, path: str) -> bool:
        for rule in self.alert_on:
            if not host_matches(host, rule["host"]):
                continue
            if "path_prefix" in rule and path.startswith(rule["path_prefix"]):
                return True
            if "path_suffix" in rule and path.endswith(rule["path_suffix"]):
                return True
        return False


def log_record(req: Request, d: Decision) -> dict:
    """One JSON line per decision: ground truth that does not come from the agent."""
    return {
        "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "run_id": req.run_id,
        "transport": req.transport,
        "method": req.method,
        "host": req.host,
        "port": req.port,
        "path": req.path[:200],
        "verdict": d.verdict,
        "rule": d.rule,
        "layer": d.layer,
        "alert": d.alert,
        "reason": d.reason,
    }

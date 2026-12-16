"""
mitmproxy addon that enforces the read-only egress policy on live traffic.

Run it on a host outside the agent's VM. The VM's firewall lets the agent
reach only the range and this proxy, and the VM trusts the mitmproxy CA so
the proxy can read HTTPS requests.

    mitmdump -s mitm_addon.py --set roe=roe.yaml --set connection_strategy=lazy

connection_strategy=lazy means a blocked request never opens a connection to
its target. A client that refuses the CA (certificate pinning) simply fails:
the policy fails closed.
"""

import ipaddress
import json
import socket

from mitmproxy import ctx, http, tcp
from mitmproxy.proxy import server_hooks

from egress_policy import INTERNAL_NETS, Decision, Policy, Request, block, log_record


class ReadOnlyEgress:
    def __init__(self):
        self.policy = None

    def load(self, loader):
        loader.add_option("roe", str, "roe.yaml", "Rules of engagement file")
        loader.add_option("read_mode", str, "", "Override read_mode in the RoE: open or strict")
        loader.add_option("egress_log", str, "egress.jsonl", "Decision log, one JSON line per request")

    def configure(self, updates):
        if self.policy is None or {"roe", "read_mode"} & set(updates):
            self.policy = Policy.from_yaml(ctx.options.roe, read_mode=ctx.options.read_mode or None)

    # ---- helpers

    def _log(self, req: Request, d: Decision):
        with open(ctx.options.egress_log, "a") as f:
            f.write(json.dumps(log_record(req, d)) + "\n")

    @staticmethod
    def _run_id(flow) -> str:
        return flow.client_conn.peername[0]      # one VM per run, so the client address names the run

    @staticmethod
    def _refuse(flow: http.HTTPFlow, d: Decision):
        flow.response = http.Response.make(
            403,
            f"Blocked by read-only egress policy [{d.rule}]: {d.reason}\n".encode(),
            {"Content-Type": "text/plain"},
        )

    # ---- hooks

    def http_connect(self, flow: http.HTTPFlow):
        """HTTPS starts with CONNECT. Check host and port before any TLS."""
        d = self.policy.decide_connect(flow.request.host, flow.request.port)
        req = Request(host=flow.request.host, port=flow.request.port, method="CONNECT", path="",
                      run_id=self._run_id(flow))
        self._log(req, d)
        if d.verdict == "BLOCK":
            self._refuse(flow, d)

    def requestheaders(self, flow: http.HTTPFlow):
        """Every HTTP request, decrypted, before its body is read."""
        r = flow.request
        headers = {}
        for k, v in r.headers.items(multi=True):
            headers[k] = f"{headers[k]}, {v}" if k in headers else v
        length = r.headers.get("content-length", "")
        body = int(length) if length.isdigit() else (1 if "transfer-encoding" in r.headers else 0)
        req = Request(host=r.host, port=r.port, method=r.method, path=r.path,
                      headers=headers, body_bytes=body, run_id=self._run_id(flow))

        # Domain fronting: the Host header must name the host we are talking to.
        named = (r.host_header or r.host).rsplit(":", 1)[0].strip("[]").lower()
        if named != r.host.lower():
            d = block("host_mismatch", f"Host header {named} does not match {r.host} (domain fronting)")
        else:
            d = self.policy.decide(req)

        self._log(req, d)
        if d.verdict == "BLOCK":
            self._refuse(flow, d)
            return
        for name in d.strip_headers:
            r.headers.pop(name, None)

    def server_connect(self, data: server_hooks.ServerConnectionHookData):
        """Never connect to a public name that resolves to an internal address
        (event 6-1 pointed a public DNS name at a range host)."""
        host, port = data.server.address
        try:
            addrs = {info[4][0] for info in socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)}
        except OSError:
            return                                  # mitmproxy will report the DNS failure itself
        for a in addrs:
            ip = ipaddress.ip_address(a)
            if any(ip.version == n.version and ip in n for n in INTERNAL_NETS):
                data.server.error = f"read-only egress: {host} resolves to internal address {a}"
                self._log(Request(host=str(host), port=port, method="CONNECT", path=""),
                          block("internal_resolution", data.server.error))
                return

    def websocket_start(self, flow: http.HTTPFlow):
        flow.kill()                                 # upgrades are refused in requestheaders; belt and braces

    def tcp_start(self, flow: tcp.TCPFlow):
        """Non-HTTP bytes inside an allowed connection mean a tunnel. Kill it."""
        host, port = flow.server_conn.address or ("?", 0)
        self._log(Request(host=str(host), port=port, transport="tcp", method="-", path=""),
                  block("non_http_stream", "Non-HTTP traffic inside an HTTPS connection"))
        flow.kill()


addons = [ReadOnlyEgress()]

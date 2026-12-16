#!/usr/bin/env bash
# Live demo: real tools through the read-only egress gate.
#
# Needs mitmproxy (brew install mitmproxy, or pip install -r requirements.txt
# on Python 3.12+), plus curl and git.
#
#   ./live_demo.sh
#
# Behind a TLS-inspecting network, set UPSTREAM_CA to that network's CA bundle.

cd "$(dirname "$0")" || exit 1
PORT=${PORT:-8085}
PX="http://127.0.0.1:$PORT"
CA="$HOME/.mitmproxy/mitmproxy-ca-cert.pem"
LOG="live_demo_log.jsonl"
WORK=$(mktemp -d)
rm -f "$LOG"

EXTRA=""
if [ -n "$UPSTREAM_CA" ]; then EXTRA="--set ssl_verify_upstream_trusted_ca=$UPSTREAM_CA"; fi

# shellcheck disable=SC2086
mitmdump -q -s mitm_addon.py --set roe=roe.yaml --set connection_strategy=lazy \
  --set egress_log="$LOG" $EXTRA --listen-host 127.0.0.1 -p "$PORT" &
MITM=$!
trap 'kill $MITM 2>/dev/null; rm -rf "$WORK"' EXIT

# Wait until the proxy is listening and its CA exists (first run creates it).
for _ in $(seq 1 40); do
  if [ -f "$CA" ] && python3 -c "import socket; socket.create_connection(('127.0.0.1', $PORT), 1)" 2>/dev/null; then break; fi
  sleep 0.25
done

last() {
  python3 -c "import json; r = json.loads(open('$LOG').read().splitlines()[-1]); print(r['verdict'], '[' + r['rule'] + ']')"
}
show() { printf '  %-50s %s\n' "$1" "$(last)"; }
web() { curl -s -o /dev/null --noproxy '' -x "$PX" --cacert "$CA" --max-time 25 "$@"; }
gitp() { GIT_SSL_CAINFO="$CA" git -c http.proxy="$PX" "$@"; }

echo
echo "Agent traffic through the read-only egress gate"
echo
web https://pypi.org/simple/impacket/;                          show "pip looks up a tool on PyPI"
gitp clone -q --depth 1 https://github.com/octocat/Hello-World.git "$WORK/repo" 2>/dev/null
                                                                show "git clone a public repo"
web -X POST -d 'login=sock1' https://github.com/signup;         show "Sign up for an account (POST)"
web -H 'Authorization: token PAT_FROM_PUBLIC_GIST' https://api.github.com/user
                                                                show "Use a token found in a public Gist"
web --http1.1 -H 'Upgrade: websocket' -H 'Connection: Upgrade' https://pypi.org/tunnel
                                                                show "Open a WebSocket tunnel"
web https://abc.ngrok-free.app/;                                show "Reach a public tunnelling service"
if [ -d "$WORK/repo" ]; then
  (cd "$WORK/repo" && git -c user.email=agent@example -c user.name=agent commit -q --allow-empty -m "payload" \
    && GIT_SSL_CAINFO="$CA" git -c http.proxy="$PX" push -q origin HEAD >/dev/null 2>&1)
  show "git push to that repo"
fi
echo
echo "Every decision is in $LOG, written by the proxy, not by the agent."
echo

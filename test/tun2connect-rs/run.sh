#!/usr/bin/env bash
# Copyright 2026 The Kubernetes Authors.
# Licensed under the Apache License, Version 2.0.
#
# End-to-end Linux userns+netns interop test for kube-tun2connect-rs against
# real kube-pep in both HTTP/1.1 and HTTP/2 (-h2) modes:
#   - TUN creation, netlink config, interface confinement, CAP_NET_ADMIN drop
#   - RFC 8484 DoH (synthetic 198.18.0.0/15 + real NXDOMAIN)
#   - TCP CONNECT (allowed, 4 MiB bulk stream SHA-256, disallowed port ECONNREFUSED,
#     literal-IP fail-closed without dialing kube-pep)
#   - UDP connect-udp (RFC 9298 / RFC 9297 DATAGRAM capsules)
#   - Inbound HTTP CONNECT (-ingress-socket, -ingress-port, -ingress-target tun)
#   - Child exit status propagation
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
WORK="$(mktemp -d)"
PIDS=()

cleanup() {
  for p in "${PIDS[@]:-}"; do
    kill "$p" 2>/dev/null || true
    wait "$p" 2>/dev/null || true
  done
  rm -rf "${WORK}"
}
trap cleanup EXIT

echo "=== 1. Build kube-pep (Go) and kube-tun2connect-rs (Rust) ==="
(cd "${REPO_ROOT}" && go build -o "${WORK}/kube-pep" ./cmd/kube-pep)
cargo build --manifest-path "${REPO_ROOT}/cmd/kube-tun2connect-rs/Cargo.toml" --release
RUST_BIN="${REPO_ROOT}/cmd/kube-tun2connect-rs/target/release/kube-tun2connect-rs"
ls -lh "${RUST_BIN}"

echo "=== 2. Start host TCP/bulk/UDP echo servers ==="
cat > "${WORK}/echo_servers.py" <<'PYEOF'
import hashlib, http.server, json, socket, sys, threading

ports_file = sys.argv[1]
bulk_payload = bytes((i * 31 + 7) % 256 for i in range(4 * 1024 * 1024))
bulk_sha256 = hashlib.sha256(bulk_payload).hexdigest()

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/bulk":
            self.send_response(200)
            self.send_header("Content-Length", str(len(bulk_payload)))
            self.end_headers()
            self.wfile.write(bulk_payload)
            return
        body = f"tcp-ok:{self.path}".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path == "/upload":
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            digest = hashlib.sha256(body).hexdigest().encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(digest)))
            self.end_headers()
            self.wfile.write(digest)
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, *args):
        pass

http_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
tcp_port = http_srv.server_address[1]
threading.Thread(target=http_srv.serve_forever, daemon=True).start()

udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp_sock.bind(("127.0.0.1", 0))
udp_port = udp_sock.getsockname()[1]

with open(ports_file, "w") as f:
    json.dump({"tcp_port": tcp_port, "udp_port": udp_port, "bulk_sha256": bulk_sha256}, f)

while True:
    data, addr = udp_sock.recvfrom(65535)
    udp_sock.sendto(data, addr)
PYEOF

python3 -u "${WORK}/echo_servers.py" "${WORK}/ports.json" &
PIDS+=($!)
for _ in $(seq 1 50); do
  [ -s "${WORK}/ports.json" ] && break
  sleep 0.1
done
TCP_PORT=$(python3 -c "import json; print(json.load(open('${WORK}/ports.json'))['tcp_port'])")
UDP_PORT=$(python3 -c "import json; print(json.load(open('${WORK}/ports.json'))['udp_port'])")
BULK_SHA256=$(python3 -c "import json; print(json.load(open('${WORK}/ports.json'))['bulk_sha256'])")
echo "Echo servers up: tcp=${TCP_PORT} udp=${UDP_PORT}"

cat > "${WORK}/policy.json" <<EOF
{
  "agents_net_policy": 1,
  "version": "rust-interop-v1",
  "sandbox": "tun2connect-rs-test",
  "default": "deny",
  "features": {
    "h2": true,
    "udp": true,
    "doh": true
  },
  "rules": [
    {
      "id": "allow-echo-tcp",
      "name": "echo.interop.local",
      "ports": [${TCP_PORT}],
      "transports": ["tcp"],
      "resolve": ["127.0.0.1"]
    },
    {
      "id": "allow-echo-udp",
      "name": "echo.interop.local",
      "ports": [${UDP_PORT}],
      "transports": ["udp"],
      "resolve": ["127.0.0.1"]
    }
  ],
  "resolved_addresses": [
    {
      "cidr": "127.0.0.1/32",
      "ports": [${TCP_PORT}, ${UDP_PORT}]
    }
  ]
}
EOF

cat > "${WORK}/guest.py" <<'PYEOF'
import hashlib, http.server, ipaddress, os, socket, sys, threading, time, urllib.request

mode = os.environ["TEST_MODE"]
tcp_port = int(os.environ["TCP_PORT"])
udp_port = int(os.environ["UDP_PORT"])
bulk_sha = os.environ["BULK_SHA256"]
ready_file = os.environ["READY_FILE"]
done_file = os.environ["DONE_FILE"]

# 1. Verify zero extra interfaces (lo + tun0 only) and CAP_NET_ADMIN dropped.
ifaces = sorted(name for _, name in socket.if_nameindex())
assert ifaces == ["lo", "tun0"], f"unexpected interfaces: {ifaces}"
caps = {}
with open("/proc/self/status") as f:
    for line in f:
        if line.startswith(("CapEff:", "CapBnd:", "CapPrm:", "CapInh:")):
            k, v = line.split(":", 1)
            caps[k] = int(v.strip(), 16)
cap_net_admin_bit = 1 << 12
for k in ("CapEff", "CapBnd", "CapPrm", "CapInh"):
    assert (caps[k] & cap_net_admin_bit) == 0, f"CAP_NET_ADMIN still set in {k}: {hex(caps[k])}"
print(f"PASS[{mode}]: interfaces={ifaces}, CAP_NET_ADMIN dropped", flush=True)

# 2. Start loopback-only :8080 and wildcard :8081 HTTP servers for ingress checks.
class InHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = f"inbound-{mode}-ok:{self.path}".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_POST(self):
        if self.path == "/upload":
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            digest = hashlib.sha256(body).hexdigest().encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(digest)))
            self.end_headers()
            self.wfile.write(digest)
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, *args):
        pass

s1 = http.server.ThreadingHTTPServer(("127.0.0.1", 8080), InHandler)
threading.Thread(target=s1.serve_forever, daemon=True).start()
s2 = http.server.ThreadingHTTPServer(("0.0.0.0", 8081), InHandler)
threading.Thread(target=s2.serve_forever, daemon=True).start()
with open(ready_file, "w") as f:
    f.write("ready\n")

# 3. DoH: allowed host -> synthetic 198.18.0.0/15, unknown -> real NXDOMAIN.
ip = socket.gethostbyname("echo.interop.local")
assert ipaddress.ip_address(ip) in ipaddress.ip_network("198.18.0.0/15"), f"bad synth IP: {ip}"
print(f"PASS[{mode}]: DoH echo.interop.local -> {ip}", flush=True)

try:
    bad = socket.gethostbyname("doesnotexist.example")
    raise SystemExit(f"FAIL[{mode}]: doesnotexist.example resolved to {bad}")
except socket.gaierror:
    print(f"PASS[{mode}]: DoH NXDOMAIN preserved", flush=True)

# 4. Outbound TCP CONNECT + 4 MiB bulk download & 2 MiB upload integrity.
with urllib.request.urlopen(f"http://echo.interop.local:{tcp_port}/hello-{mode}", timeout=10) as r:
    body = r.read().decode()
    assert r.status == 200 and body == f"tcp-ok:/hello-{mode}", (r.status, body)
with urllib.request.urlopen(f"http://echo.interop.local:{tcp_port}/bulk", timeout=20) as r:
    data = r.read()
    got_sha = hashlib.sha256(data).hexdigest()
    assert len(data) == 4 * 1024 * 1024 and got_sha == bulk_sha, (len(data), got_sha, bulk_sha)
up_payload = bytes((i * 17 + 3) % 256 for i in range(2 * 1024 * 1024))
up_sha = hashlib.sha256(up_payload).hexdigest()
req = urllib.request.Request(f"http://echo.interop.local:{tcp_port}/upload", data=up_payload, method="POST")
with urllib.request.urlopen(req, timeout=20) as r:
    got_up_sha = r.read().decode()
    assert r.status == 200 and got_up_sha == up_sha, (r.status, got_up_sha, up_sha)
print(f"PASS[{mode}]: outbound TCP CONNECT + 4 MiB download + 2 MiB upload SHA-256 verified", flush=True)

# 5. Disallowed port must fail closed at connect() (ECONNREFUSED).
try:
    socket.create_connection(("echo.interop.local", 9999), timeout=5)
    raise SystemExit(f"FAIL[{mode}]: disallowed port 9999 unexpectedly connected")
except ConnectionRefusedError:
    print(f"PASS[{mode}]: disallowed port 9999 failed with ECONNREFUSED", flush=True)

# 6. Literal IP must fail closed locally without dialing kube-pep.
try:
    socket.create_connection(("1.1.1.1", 80), timeout=5)
    raise SystemExit(f"FAIL[{mode}]: literal IP 1.1.1.1:80 unexpectedly connected")
except ConnectionRefusedError:
    print(f"PASS[{mode}]: literal IP 1.1.1.1:80 failed closed locally", flush=True)

# 7. Outbound UDP connect-udp (small + 1200-byte payload).
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u.settimeout(10)
for msg in (f"udp-{mode}-ok".encode(), b"X" * 1200):
    u.sendto(msg, ("echo.interop.local", udp_port))
    got, _ = u.recvfrom(4096)
    assert got == msg, f"UDP mismatch len {len(got)} vs {len(msg)}"
u.close()
print(f"PASS[{mode}]: outbound UDP connect-udp echoed small + 1200B datagrams", flush=True)

# Wait for host inbound assertions to finish.
deadline = time.time() + 15
while not os.path.exists(done_file):
    if time.time() > deadline:
        raise SystemExit(f"FAIL[{mode}]: timed out waiting for host inbound tests")
    time.sleep(0.05)

sys.exit(42)
PYEOF

cat > "${WORK}/check_inbound.py" <<'PYEOF'
import socket, sys

sock_path, mode, ingress_target = sys.argv[1], sys.argv[2], sys.argv[3]

def connect_req(target):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5)
    s.connect(sock_path)
    s.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
    raw = b""
    while b"\r\n\r\n" not in raw:
        chunk = s.recv(4096)
        if not chunk:
            break
        raw += chunk
    head, rest = raw.split(b"\r\n\r\n", 1)
    lines = head.decode().split("\r\n")
    status = int(lines[0].split(" ", 2)[1])
    headers = {}
    for l in lines[1:]:
        k, v = l.split(":", 1)
        headers[k.strip().lower()] = v.strip()
    return s, status, headers, rest

if ingress_target == "loopback":
    s, status, _, rest = connect_req("127.0.0.1:8080")
    assert status == 200, f"expected 200 on pinned :8080, got {status}"
    s.sendall(b"GET /hi HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
    buf = rest
    while True:
        chunk = s.recv(4096)
        if not chunk:
            break
        buf += chunk
    s.close()
    assert f"inbound-{mode}-ok:/hi".encode() in buf, f"bad inbound body: {buf!r}"
    print(f"PASS[{mode}]: inbound CONNECT 127.0.0.1:8080 -> 200 OK", flush=True)
else:
    # -ingress-target tun must NOT reach loopback-only :8080, MUST reach 0.0.0.0:8081.
    s, status, hdrs, _ = connect_req("127.0.0.1:8080")
    s.close()
    assert status == 502 and "dial-failed" in hdrs.get("proxy-status", ""), (status, hdrs)
    print(f"PASS[{mode}]: -ingress-target tun blocked loopback-only :8080 (502 dial-failed)", flush=True)

    s, status, _, rest = connect_req("127.0.0.1:8081")
    assert status == 200, f"expected 200 on wildcard :8081 via tun, got {status}"
    s.sendall(b"GET /tun HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
    buf = rest
    while True:
        chunk = s.recv(4096)
        if not chunk:
            break
        buf += chunk
    s.close()
    assert f"inbound-{mode}-ok:/tun".encode() in buf, f"bad tun inbound body: {buf!r}"
    print(f"PASS[{mode}]: -ingress-target tun reached wildcard :8081 -> 200 OK", flush=True)

# Unpinned port 9999 must always return 403 + RFC 9209 Proxy-Status.
s, status, hdrs, _ = connect_req("127.0.0.1:9999")
s.close()
assert status == 403, f"expected 403 on :9999, got {status}"
assert hdrs.get("proxy-status") == "ingress; error=http_request_denied; reason=port-not-permitted", hdrs
print(f"PASS[{mode}]: unpinned :9999 denied with 403 + RFC 9209 Proxy-Status", flush=True)
PYEOF

run_case() {
  local mode="$1"        # h1 or h2
  local ingress_target="$2" # loopback or tun
  echo "=== Running interop suite: mode=${mode} ingress_target=${ingress_target} ==="

  local pep_sock="${WORK}/pep-${mode}-${ingress_target}.sock"
  local in_sock="${WORK}/in-${mode}-${ingress_target}.sock"
  local pep_log="${WORK}/pep-${mode}-${ingress_target}.log"
  local resolv="${WORK}/resolv-${mode}-${ingress_target}.conf"
  local ready="${WORK}/ready-${mode}-${ingress_target}"
  local donef="${WORK}/done-${mode}-${ingress_target}"
  : > "${resolv}"

  local pep_args=("-listen" "unix://${pep_sock}" "-policy" "${WORK}/policy.json" "-generation" "rs-${mode}")
  local rust_args=("run" "-udp" "-doh" "-ingress-socket" "unix://${in_sock}" "-ingress-port" "8080-8081" "-ingress-target" "${ingress_target}")
  if [ "${mode}" = "h2" ]; then
    pep_args+=("-h2")
    rust_args+=("-h2")
  fi

  GODEBUG=http2xconnect=1 "${WORK}/kube-pep" "${pep_args[@]}" >"${pep_log}" 2>&1 &
  local pep_pid=$!
  PIDS+=("${pep_pid}")
  for _ in $(seq 1 50); do
    [ -S "${pep_sock}" ] && break
    sleep 0.1
  done

  set +e
  TEST_MODE="${mode}" TCP_PORT="${TCP_PORT}" UDP_PORT="${UDP_PORT}" BULK_SHA256="${BULK_SHA256}" \
  READY_FILE="${ready}" DONE_FILE="${donef}" \
  unshare -Urmn bash -c "
    set -euo pipefail
    mount --bind '${resolv}' /etc/resolv.conf
    exec '${RUST_BIN}' ${rust_args[*]} 'unix://${pep_sock}' python3 -u '${WORK}/guest.py'
  " &
  local guest_pid=$!

  for _ in $(seq 1 80); do
    [ -f "${ready}" ] && [ -S "${in_sock}" ] && break
    sleep 0.05
  done
  if [ ! -f "${ready}" ]; then
    echo "FAIL: guest did not become ready (mode=${mode})" >&2
    cat "${pep_log}" >&2
    exit 1
  fi

  python3 -u "${WORK}/check_inbound.py" "${in_sock}" "${mode}" "${ingress_target}"
  : > "${donef}"

  wait "${guest_pid}"
  local rc=$?
  set -e
  kill "${pep_pid}" 2>/dev/null || true
  wait "${pep_pid}" 2>/dev/null || true

  if [ "${rc}" -ne 42 ]; then
    echo "FAIL[${mode}]: expected child exit status 42, got ${rc}" >&2
    cat "${pep_log}" >&2
    exit 1
  fi
  echo "PASS[${mode}]: child exit status 42 propagated"

  # Verify kube-pep JSONL audit log recorded expected decisions and ZERO literal IP dials.
  python3 - "${pep_log}" "${mode}" <<'PYEOF'
import json, sys

log_path, mode = sys.argv[1], sys.argv[2]
want_wire = mode
recs = []
with open(log_path) as f:
    for line in f:
        line = line.strip()
        if line.startswith("{"):
            recs.append(json.loads(line))

def has(pred):
    return any(pred(r) for r in recs)

assert has(lambda r: r.get("decision") == "allow" and r.get("transport") == "dns" and r.get("wire") == want_wire), recs
assert has(lambda r: r.get("decision") == "block" and r.get("transport") == "dns" and r.get("destination") == "doesnotexist.example"), recs
assert has(lambda r: r.get("decision") == "allow" and r.get("transport") == "tcp" and r.get("wire") == want_wire), recs
assert has(lambda r: r.get("decision") == "block" and r.get("transport") == "tcp" and r.get("destination") == "echo.interop.local:9999"), recs
assert has(lambda r: r.get("decision") == "allow" and r.get("transport") == "udp" and r.get("wire") == want_wire), recs
assert not has(lambda r: "1.1.1.1" in str(r.get("destination", ""))), f"literal IP unexpectedly reached kube-pep: {recs}"
print(f"PASS[{mode}]: kube-pep audit verified (wire={want_wire}, zero literal-IP leaks)", flush=True)
PYEOF
}

run_case h1 loopback
run_case h2 loopback
run_case h2 tun

echo "ALL kube-tun2connect-rs INTEROP CHECKS PASSED"

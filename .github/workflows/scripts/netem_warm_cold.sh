#!/usr/bin/env bash
set -euo pipefail
OUT_CSV="${1:-artifacts/netem_warm_cold.csv}"
echo "tcp_mode,loss_pct,regime,bytes,mss,med_ms,iqr_ms,p95_ms" > "$OUT_CSV"

cleanup() {
  ip netns del ns_tx 2>/dev/null || true
  ip netns del ns_rx 2>/dev/null || true
}
trap cleanup EXIT
cleanup

ip netns add ns_tx
ip netns add ns_rx
ip link add veth_tx type veth peer name veth_rx
ip link set veth_tx netns ns_tx
ip link set veth_rx netns ns_rx
ip netns exec ns_tx ip addr add 10.200.1.1/24 dev veth_tx
ip netns exec ns_rx ip addr add 10.200.1.2/24 dev veth_rx
ip netns exec ns_tx ip link set lo up && ip netns exec ns_tx ip link set veth_tx mtu 1500 up
ip netns exec ns_rx ip link set lo up && ip netns exec ns_rx ip link set veth_rx mtu 1500 up

# Ensure explicit initcwnd=10 on cold tests & disable slow_start_after_idle on warm tests
ip netns exec ns_tx ip route replace 10.200.1.0/24 dev veth_tx initcwnd 10

PY_HARNESS=$(cat << 'EOF'
import socket, struct, sys, threading, time
import numpy as np

mode, nbytes, rounds = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
payload = b"\xab" * nbytes
PORT = 19001

def run_server():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", PORT))
    s.listen(8)
    if mode == "warm":
        conn, _ = s.accept()
        for _ in range(rounds + 5):
            hdr = conn.recv(4)
            if not hdr: break
            sz = struct.unpack("!I", hdr)[0]
            rem = sz
            while rem > 0:
                chunk = conn.recv(min(65536, rem))
                if not chunk: break
                rem -= len(chunk)
            conn.sendall(b"OK")
        conn.close()
    else:
        for _ in range(rounds):
            conn, _ = s.accept()
            hdr = conn.recv(4)
            sz = struct.unpack("!I", hdr)[0]
            rem = sz
            while rem > 0:
                chunk = conn.recv(min(65536, rem))
                if not chunk: break
                rem -= len(chunk)
            conn.sendall(b"OK")
            conn.close()
    s.close()

if sys.argv[4] == "server":
    run_server()
else:
    times = []
    if mode == "warm":
        c = socket.create_connection(("10.200.1.2", PORT))
        c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        # 5 warm-up QC bursts to open congestion window to BDP (~1 MiB)
        for _ in range(5):
            c.sendall(struct.pack("!I", nbytes) + payload)
            assert c.recv(2) == b"OK"
        for _ in range(rounds):
            t0 = time.perf_counter()
            c.sendall(struct.pack("!I", nbytes) + payload)
            assert c.recv(2) == b"OK"
            times.append((time.perf_counter() - t0) * 1000.0)
        c.close()
    else:
        for _ in range(rounds):
            t0 = time.perf_counter()
            c = socket.create_connection(("10.200.1.2", PORT))
            c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            c.sendall(struct.pack("!I", nbytes) + payload)
            assert c.recv(2) == b"OK"
            c.close()
            times.append((time.perf_counter() - t0) * 1000.0)
    arr = np.array(times)
    print(f"{np.median(arr):.1f},{np.percentile(arr,75)-np.percentile(arr,25):.1f},{np.percentile(arr,95):.1f}")
EOF
)

declare -A REGIMES=(
  ["ResK3_Normal_f14"]=116302
  ["ResK3_Grief_MQOM_TC_f14"]=319192
  ["ResK3_Grief_SLHf_TC_f14"]=712592
  ["Homog_Dual_SLHf_f14"]=1130577
)

for LOSS in 0.0 0.1 0.5 1.0; do
  ip netns exec ns_tx tc qdisc replace dev veth_tx root netem delay 40ms 5ms distribution normal rate 100mbit loss "${LOSS}%"
  ip netns exec ns_rx tc qdisc replace dev veth_rx root netem delay 40ms 5ms distribution normal rate 100mbit loss "${LOSS}%"
  for MODE in warm cold; do
    if [ "$MODE" = "warm" ]; then
      ip netns exec ns_tx sysctl -qw net.ipv4.tcp_slow_start_after_idle=0
    else
      ip netns exec ns_tx sysctl -qw net.ipv4.tcp_slow_start_after_idle=1
    fi
    for REG in ResK3_Normal_f14 ResK3_Grief_MQOM_TC_f14 ResK3_Grief_SLHf_TC_f14 Homog_Dual_SLHf_f14; do
      BYTES=${REGIMES[$REG]}
      MSS=$(( (BYTES + 1447) / 1448 ))
      ip netns exec ns_rx python3 -c "$PY_HARNESS" "$MODE" "$BYTES" 50 server &
      SRV_PID=$!
      sleep 0.15
      STATS=$(ip netns exec ns_tx python3 -c "$PY_HARNESS" "$MODE" "$BYTES" 50 client)
      wait "$SRV_PID"
      echo "${MODE},${LOSS},${REG},${BYTES},${MSS},${STATS}" | tee -a "$OUT_CSV"
    done
  done
done

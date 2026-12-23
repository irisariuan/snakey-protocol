#!/bin/sh
# End-to-end test of a chain of servers over real interfaces. Needs Linux,
# root, iproute2, ping and python3.
#
#   device ══ server A ══ server B ══ server C ── 203.0.113.1
#
# Four network namespaces in a row; each can reach only its neighbours.
# All servers use the same tunnel network, as servers set up with the
# defaults do. A and B have the address 203.0.113.1 too, on a service that
# answers with their own name: an answer from them is a leak.
#
#   scripts/hop-e2e.sh [path-to-snakey-binary]
set -eu

BIN=${1:-}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
D=snakey-he-dev
A=snakey-he-a
B=snakey-he-b
C=snakey-he-c
PIDS=""

cleanup() {
	for p in $PIDS; do kill "$p" 2>/dev/null || true; done
	sleep 0.3
	for n in $D $A $B $C; do ip netns del $n 2>/dev/null || true; done
	rm -rf "$WORK"
}
trap cleanup EXIT

if [ -z "$BIN" ]; then
	BIN=$WORK/snakey
	(cd "$ROOT" && go build -o "$BIN" ./cmd/snakey)
fi

for n in $D $A $B $C; do ip netns del $n 2>/dev/null || true; ip netns add $n; ip -n $n link set lo up; done
join() { # $1 $2 = namespaces, $3 = network
	ip link add "he-$3l" netns "$1" type veth peer name "he-$3r" netns "$2"
	ip -n "$1" addr add "172.31.$3.1/24" dev "he-$3l"
	ip -n "$2" addr add "172.31.$3.2/24" dev "he-$3r"
	ip -n "$1" link set "he-$3l" up
	ip -n "$2" link set "he-$3r" up
}
join $D $A 1
join $A $B 2
join $B $C 3
# A way out for the device beside the tunnel, to see leaks there.
ip -n $D route add default via 172.31.1.2
for n in $A $B $C; do ip -n $n addr add 203.0.113.1/32 dev lo; done

cd "$WORK"
cat > say.py <<'PY'
# Answers every TCP connection with a name, and sends UDP packets back.
import socket, sys, threading
def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("203.0.113.1", 81))
    while True:
        b, a = s.recvfrom(65536)
        s.sendto(b, a)
threading.Thread(target=udp, daemon=True).start()
s = socket.create_server(("203.0.113.1", 80))
while True:
    c, _ = s.accept()
    c.sendall(sys.argv[1].encode() + b"\n")
    c.close()
PY
cat > ask.py <<'PY'
# ask.py tcp: prints who answers. ask.py udp: checks that a packet too
# large for the tunnel, sent in parts, comes back whole.
import socket, sys
if sys.argv[1] == "tcp":
    try:
        print(socket.create_connection(("203.0.113.1", 80), float(sys.argv[2])).makefile().readline().strip())
    except OSError:
        print("nobody")
else:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    b = bytes(range(256)) * 12
    s.sendto(b, ("203.0.113.1", 81))
    sys.exit(s.recvfrom(65536)[0] != b)
PY
for n in $A $B $C; do
	ip netns exec $n python3 say.py "$n" &
	PIDS="$PIDS $!"
done

for k in dev a b c; do
	"$BIN" keygen -name $k | sed -n 's/^pin: //p' > $k.pin
	"$BIN" mambakey > $k.mamba
done
KNOCK=$("$BIN" knockkey)
key() { sed -n "s/^$2: *//p" "$1.mamba"; }

server() { # $1 = name, $2 = its device, $3 = more config
	cat > $1.json <<EOF2
{
  "identity": {"cert": "$1.crt", "key": "$1.key"},
  "knock_key": "$KNOCK",
  "quic_listen": ":443",
  "mamba_listen": ":7443",
  "mamba_key": "$(key $1 private)",
  "cobra_listen": ":7443",
  "ws_listen": ":8443",
  "ws_path": "/hop-e2e",
  "ws_tls": true,
  "addresses": ["10.99.0.1/24"],
  $3
  "devices": [{"name": "$2", "pin": "$(cat $2.pin)", "mamba_key": "$(key $2 public)", "addresses": ["10.99.0.2"]}]
}
EOF2
}
client() { # $1 = name, $2 = its server, $3 = the server's address, $4 = transport
	cat > $1-client.json <<EOF2
{
  "identity": {"cert": "$1.crt", "key": "$1.key"},
  "server_pin": "$(cat $2.pin)",
  "transports": ["$4"],
  "quic": {"addr": "$3:443", "server_name": "snakey.test", "knock_key": "$KNOCK"},
  "ws": {"url": "wss://$3:8443/hop-e2e", "pin_outer": true},
  "mamba": {"addr": "$3:7443", "server_key": "$(key $2 public)", "key": "$(key $1 private)"},
  "cobra": {"addr": "$3:7443"},
  "no_server_dns": true
}
EOF2
}

fail() { echo "FAIL: $*"; for f in dev a b c; do echo "--- $f.log"; cat $f.log 2>/dev/null || true; done; exit 1; }
wait_log() { # $1 = file, $2 = text, $3 = tenths of a second
	i=0
	until grep -q "$2" "$1" 2>/dev/null; do
		i=$((i + 1))
		[ $i -lt "$3" ] || return 1
		sleep 0.1
	done
}
start() { # $1 = name, $2 = namespace, $3 = server|client, $4 = config; sets PID
	: > $1.log
	ip netns exec $2 "$BIN" $3 -config $4 2>> $1.log &
	PID=$!
	PIDS="$PIDS $PID"
}
stop() { kill "$1" 2>/dev/null || true; wait "$1" 2>/dev/null || true; }
who() { ip netns exec $D python3 ask.py tcp ${1:-3}; }
into_tunnel() { ip -n $D route get 203.0.113.1 | grep -q "dev snakey0"; }

server c b '"routes": ["0.0.0.0/0"],'
server b a '"next": {"config": "b-client.json"},'
server a dev '"next": {"config": "a-client.json"},'
client b c 172.31.3.2 mamba
client dev a 172.31.1.2 mamba
start c $C server c.json; CPID=$PID
start b $B server b.json; BPID=$PID
wait_log b.log "connected to the next server" 100 || fail "B did not connect to C"

for T in mamba cobra quic ws; do
	echo "== A to B on $T"
	rm -f a-client.state.json dev-client.state.json
	client a b 172.31.2.2 $T
	start a $A server a.json; APID=$PID
	start dev $D client dev-client.json; DPID=$PID
	wait_log a.log "connected to the next server" 100 || fail "$T: A did not connect to B"
	wait_log dev.log "tunnel up" 100 || fail "$T: the device did not connect"
	i=0
	until into_tunnel; do i=$((i + 1)); [ $i -lt 50 ] || fail "$T: the device was not told C's routes"; sleep 0.1; done
	GOT=$(who)
	[ "$GOT" = $C ] || fail "$T: $GOT answered, not C"
	ip netns exec $D ping -c 3 -i 0.2 -W 2 -q 203.0.113.1 > /dev/null || fail "$T: ping through the chain"
	ip netns exec $D python3 ask.py udp || fail "$T: a UDP packet in parts did not come back"
	ip netns exec $D ping -c 1 -W 2 -q 10.99.0.1 > /dev/null || fail "$T: the device's own server is out of reach"
	echo "   TCP, UDP and ping leave at C"
	[ $T = ws ] || { stop $DPID; stop $APID; }
done

echo "== the last hop goes away"
stop $CPID
sleep 0.5
GOT=$(who 2)
[ "$GOT" = nobody ] || fail "leak: $GOT answered while C was down"
start c $C server c.json; CPID=$PID
i=0
until [ "$(who 1)" = $C ]; do i=$((i + 1)); [ $i -lt 60 ] || fail "the chain did not come back"; done
echo "   nothing left anywhere else, and the chain came back"

echo "== A starts again while B is down"
stop $BPID
stop $APID
rm a-client.state.json # as if the next server were new
start a $A server a.json; APID=$PID
i=0
until [ "$(grep -c "tunnel up" dev.log)" -ge 2 ]; do i=$((i + 1)); [ $i -lt 400 ] || fail "the device did not reconnect"; sleep 0.1; done
into_tunnel || fail "leak: the device's traffic goes beside the tunnel"
GOT=$(who 2)
[ "$GOT" = nobody ] || fail "leak: $GOT answered while B was down"
echo "   the device keeps the routes; nothing leaves at A"
echo "PASS"

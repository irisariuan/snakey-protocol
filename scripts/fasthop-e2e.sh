#!/bin/sh
# End-to-end test of fast hop over real interfaces: a client that connects
# straight to the last server of a chain, beside its session with the first. Needs Linux,
# root, iproute2, ping and python3.
#
#   device ══ server A ══ server B ══ server C ── 203.0.113.1
#
# Four network namespaces in a row. A and B forward, so the device can reach
# the servers further on without the tunnel too.
# All servers use the same tunnel network, as servers set up with the
# defaults do. A and B have the address 203.0.113.1 too, on a service that
# answers with their own name: an answer from them is a leak.
#
#   scripts/fasthop-e2e.sh [path-to-snakey-binary]
set -eu

BIN=${1:-}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
D=snakey-fh-dev
A=snakey-fh-a
B=snakey-fh-b
C=snakey-fh-c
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
	ip link add "fh-$3l" netns "$1" type veth peer name "fh-$3r" netns "$2"
	ip -n "$1" addr add "172.31.$3.1/24" dev "fh-$3l"
	ip -n "$2" addr add "172.31.$3.2/24" dev "fh-$3r"
	ip -n "$1" link set "fh-$3l" up
	ip -n "$2" link set "fh-$3r" up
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
def echo(c):
    while b := c.recv(100):
        c.sendall(b)
def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("203.0.113.1", 81))
    while True:
        b, a = s.recvfrom(65536)
        s.sendto(b, a)
threading.Thread(target=udp, daemon=True).start()
s = socket.create_server(("203.0.113.1", 80))
while True:
    c, a = s.accept()
    # The name, and which tunnel address asked: 10.99.0.2 is the server
    # before this one, another one is a guest.
    c.sendall(f"{sys.argv[1]} {a[0]}\n".encode())
    threading.Thread(target=echo, args=(c,), daemon=True).start()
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
elif sys.argv[1] == "stay":
    # One connection that goes on while the direct session comes up and
    # goes: a letter there and back every 0.1 s, until the file is gone.
    import os, time
    s = socket.create_connection(("203.0.113.1", 80), 5)
    print(s.recv(100).decode().strip(), flush=True)
    while os.path.exists(sys.argv[2]):
        s.sendall(b"x")
        if s.recv(1) != b"x":
            sys.exit(1)
        time.sleep(0.1)
    print("whole", flush=True)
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

server() { # $1 = name, $2 = its device, $3 = more config, $4 = may its device issue passes
	cat > $1.json <<EOF2
{
  "identity": {"cert": "$1.crt", "key": "$1.key"},
  "knock_key": "$KNOCK",
  "quic_listen": ":443",
  "mamba_listen": ":7443",
  "mamba_key": "$(key $1 private)",
  "cobra_listen": ":7443",
  "ws_listen": ":8443",
  "ws_path": "/fasthop-e2e",
  "ws_tls": true,
  "addresses": ["10.99.0.1/24"],
  "name": "$1",
  "pass_grace": 6,
  $3
  "devices": [{"name": "$2", "pin": "$(cat $2.pin)", "mamba_key": "$(key $2 public)", "addresses": ["10.99.0.2"], "may_issue": ${4:-true}}]
}
EOF2
}
client() { # $1 = name, $2 = its server, $3 = the server's address, $4 = transport, $5 = more
	cat > $1-client.json <<EOF2
{
  "identity": {"cert": "$1.crt", "key": "$1.key"},
  "server_pin": "$(cat $2.pin)",
  "transports": ["$4"],
  "quic": {"addr": "$3:443", "server_name": "snakey.test", "knock_key": "$KNOCK"},
  "ws": {"url": "wss://$3:8443/fasthop-e2e", "pin_outer": true},
  "mamba": {"addr": "$3:7443", "server_key": "$(key $2 public)", "key": "$(key $1 private)"},
  "cobra": {"addr": "$3:7443"},
  "no_server_dns": true${5:-}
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
who() { ip netns exec $D python3 ask.py tcp ${1:-3} | sed 's/ 10\.99\.0\.2$/ chain/; s/ 10\.99\.0\.[0-9]*$/ direct/'; }
into_tunnel() { ip -n $D route get 203.0.113.1 | grep -q "dev snakey0"; }

ip netns exec $A sysctl -qw net.ipv4.ip_forward=1
ip netns exec $B sysctl -qw net.ipv4.ip_forward=1
ip -n $A route add 172.31.3.0/24 via 172.31.2.2
ip -n $B route add 172.31.1.0/24 via 172.31.2.1
ip -n $C route add default via 172.31.3.1

FAST=',
  "fast_hop": true'
server c b '"routes": ["0.0.0.0/0"],'
server b a '"next": {"config": "b-client.json"},'
server a dev '"next": {"config": "a-client.json"},'
client a b 172.31.2.2 mamba
start c $C server c.json; CPID=$PID
for T in mamba cobra quic ws; do
	echo "== the last server on $T"
	client b c 172.31.3.2 $T
	client dev a 172.31.1.2 mamba "$FAST"
	start b $B server b.json; BPID=$PID
	wait_log b.log "connected to the next server" 100 || fail "$T: B did not connect to C"
	start a $A server a.json; APID=$PID
	wait_log a.log "connected to the next server" 100 || fail "$T: A did not connect to B"
	start dev $D client dev-client.json; DPID=$PID
	wait_log dev.log "direct session up" 150 || fail "$T: no direct session"
	GOT=$(who)
	[ "$GOT" = "$C direct" ] || fail "$T: a new connection ended as: $GOT"
	ip netns exec $D ping -c 3 -i 0.2 -W 2 -q 203.0.113.1 > /dev/null || fail "$T: ping"
	ip netns exec $D python3 ask.py udp || fail "$T: a UDP packet in parts did not come back"
	ip netns exec $D ping -c 1 -W 2 -q 10.99.0.1 > /dev/null || fail "$T: the device's own server is out of reach"
	echo "   new connections go straight to C"
	if [ $T = mamba ]; then
		ip netns exec $D "$BIN" path -config dev-client.json > path || fail "snakey path"
		sed 's/^/   | /' path
		[ "$(grep -c "can be skipped" path)" = 2 ] || fail "the path is wrong"
	fi
	[ $T = ws ] || { stop $DPID; stop $APID; stop $BPID; }
done

echo "== C cannot be reached directly"
# Only the device's way there: A and B still reach C.
stop $DPID
ip -n $A route add blackhole 172.31.3.2/32 table 99
ip -n $A rule add from 172.31.1.1 table 99
start dev $D client dev-client.json; DPID=$PID
wait_log dev.log "tunnel up" 100 || fail "the device did not connect"
[ "$(who)" = "$C chain" ] || fail "the chain does not carry a new connection meanwhile"
touch going
ip netns exec $D python3 ask.py stay going > stay.log 2>&1 &
SPID=$!
PIDS="$PIDS $SPID"
wait_log dev.log "direct session up" 500 || fail "no direct session with B instead"
grep -q "direct session up.*server=172.31.2.2.*skipped=1" dev.log || fail "not with B"
[ "$(who)" = "$C chain" ] || fail "B does not pass the direct session on"
echo "   the chain carries connections, then the device goes straight to B"
rm going
wait $SPID || fail "a connection from before did not survive: $(cat stay.log)"
grep -q whole stay.log || fail "a connection from before broke"
echo "   a connection from before went on where it was"
ip -n $A rule del from 172.31.1.1 table 99

echo "== B lets A issue no passes"
stop $DPID; stop $APID; stop $BPID
server b a '"next": {"config": "b-client.json"},' false
start b $B server b.json; BPID=$PID
wait_log b.log "connected to the next server" 100 || fail "B did not connect to C"
start a $A server a.json; APID=$PID
wait_log a.log "connected to the next server" 100 || fail "A did not connect to B"
start dev $D client dev-client.json; DPID=$PID
wait_log dev.log "no direct session" 100 || fail "the client does not say why"
[ "$(who)" = "$C chain" ] || fail "the chain does not work"
ip netns exec $D "$BIN" path -config dev-client.json > path || fail "snakey path"
sed 's/^/   | /' path
grep -q 'passes are off here for "a"' path || fail "the path does not say why"

echo "== the direct session ends, the chain goes on"
stop $DPID; stop $BPID
server b a '"next": {"config": "b-client.json"},'
start b $B server b.json; BPID=$PID
wait_log b.log "connected to the next server" 100 || fail "B did not connect to C"
start dev $D client dev-client.json; DPID=$PID
wait_log dev.log "direct session up" 400 || fail "no direct session"
[ "$(who)" = "$C direct" ] || fail "not direct"
stop $BPID
GOT=$(who 2)
[ "$GOT" = "$C direct" ] || fail "the direct session depends on B at once: $GOT"
stop $APID
GOT=$(who 2)
case "$GOT" in "$A"*|"$B"*) fail "leak: $GOT answered";; esac
echo "   nothing leaves anywhere else"
echo "PASS"

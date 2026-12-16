#!/bin/sh
# End-to-end test of passes over real interfaces. Needs Linux, root,
# iproute2 and ping.
#
# Three network namespaces: a server, an issuing device (it may issue
# passes) and a guest. The issuing device connects, asks the server for a
# pass for the guest's keys and hands the token over; the guest connects
# with the token and its own keys, on each transport. Then the pass is
# cancelled and the guest's session must end.
#
#   scripts/pass-e2e.sh [path-to-snakey-binary]
set -eu

BIN=${1:-}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
S=snakey-pe-srv
I=snakey-pe-iss
G=snakey-pe-gst
PIDS=""

cleanup() {
	for p in $PIDS; do kill "$p" 2>/dev/null || true; done
	sleep 0.3
	for n in $S $I $G; do ip netns del $n 2>/dev/null || true; done
	rm -rf "$WORK"
}
trap cleanup EXIT

if [ -z "$BIN" ]; then
	BIN=$WORK/snakey
	(cd "$ROOT" && go build -o "$BIN" ./cmd/snakey)
fi

for n in $S $I $G; do ip netns del $n 2>/dev/null || true; ip netns add $n; ip -n $n link set lo up; done
ip link add pe-si netns $S type veth peer name pe-i netns $I
ip link add pe-sg netns $S type veth peer name pe-g netns $G
ip -n $S addr add 172.31.1.1/24 dev pe-si
ip -n $S addr add 172.31.2.1/24 dev pe-sg
ip -n $I addr add 172.31.1.2/24 dev pe-i
ip -n $G addr add 172.31.2.2/24 dev pe-g
for l in "$S pe-si" "$S pe-sg" "$I pe-i" "$G pe-g"; do set -- $l; ip -n $1 link set $2 up; done
ip -n $G route add 172.31.1.0/24 via 172.31.2.1
ip -n $I route add 172.31.2.0/24 via 172.31.1.1
ip -n $S addr add 192.168.78.1/24 dev lo

cd "$WORK"
SPIN=$("$BIN" keygen -name server | sed -n 's/^pin: //p')
IPIN=$("$BIN" keygen -name router | sed -n 's/^pin: //p')
GPIN=$("$BIN" keygen -name guest | sed -n 's/^pin: //p')
KNOCK=$("$BIN" knockkey)
"$BIN" mambakey > server.mamba
"$BIN" mambakey > router.mamba
"$BIN" mambakey > guest.mamba
key() { sed -n "s/^$2: *//p" "$1.mamba"; }

server_config() { # $1 = may_issue
	cat > server.json <<EOF
{
  "identity": {"cert": "server.crt", "key": "server.key"},
  "knock_key": "$KNOCK",
  "quic_listen": ":443",
  "mamba_listen": ":7443",
  "mamba_key": "$(key server private)",
  "cobra_listen": ":7443",
  "ws_listen": ":8443",
  "ws_path": "/pass-e2e",
  "ws_tls": true,
  "addresses": ["10.98.0.1/24"],
  "routes": ["10.98.0.0/24", "192.168.78.0/24"],
  "pass_grace": 6,
  "devices": [{"name": "router", "pin": "$IPIN", "mamba_key": "$(key router public)", "addresses": ["10.98.0.2"], "may_issue": $1}]
}
EOF
}
cat > router.json <<EOF
{
  "identity": {"cert": "router.crt", "key": "router.key"},
  "server_pin": "$SPIN",
  "quic": {"addr": "172.31.1.1:443", "server_name": "snakey.test", "knock_key": "$KNOCK"},
  "ws": {"url": "wss://172.31.1.1:8443/pass-e2e", "pin_outer": true},
  "mamba": {"addr": "172.31.1.1:7443", "server_key": "$(key server public)", "key": "$(key router private)"},
  "cobra": {"addr": "172.31.1.1:7443"},
  "no_server_dns": true
}
EOF

fail() { echo "FAIL: $*"; for f in server router guest issue; do echo "--- $f.log"; cat $f.log 2>/dev/null || true; done; exit 1; }
wait_log() { # $1 = file, $2 = text, $3 = tenths of a second
	i=0
	until grep -q "$2" "$1" 2>/dev/null; do
		i=$((i + 1))
		[ $i -lt "$3" ] || return 1
		sleep 0.1
	done
}
start_server() {
	: > server.log
	ip netns exec $S "$BIN" server -config server.json 2>> server.log &
	SPID=$!
	PIDS="$PIDS $SPID"
	sleep 0.5
}
start_router() {
	: > router.log
	ip netns exec $I "$BIN" client -config router.json 2>> router.log &
	RPID=$!
	PIDS="$PIDS $RPID"
	wait_log router.log "tunnel up" 100 || fail "issuing device did not connect"
}
stop() { kill "$1" 2>/dev/null || true; wait "$1" 2>/dev/null || true; }

echo "== a device without may_issue is refused"
server_config false
start_server
start_router
if ip netns exec $I "$BIN" pass issue -config router.json -server 10.98.0.1 -pin "$GPIN" > token 2> issue.log; then
	fail "a device without may_issue got a pass"
fi
grep -Eq "refused|connection refused" issue.log || fail "refusal not explained"
echo "   refused: $(tail -1 issue.log)"
stop $RPID
stop $SPID

server_config true
start_server
start_router
grep -q "pass service listening" server.log || fail "pass service not started"

for T in mamba cobra quic ws; do
	echo "== guest on $T"
	: > issue.log
	: > token # empty it here: a background job opens its file later
	ip netns exec $I "$BIN" pass issue -config router.json -server 10.98.0.1 -name phone -pin "$GPIN" -mamba-key "$(key guest public)" -hold > token 2> issue.log &
	HPID=$!
	PIDS="$PIDS $HPID"
	wait_log token "snakey-pass:" 50 || fail "$T: no token"
	"$BIN" pass client -token "$(cat token)" -cert guest.crt -key guest.key -mamba-key "$(key guest private)" > guest.json || fail "$T: pass client"
	# Pin the transport, keep DNS alone.
	sed -i "s/\"server_pin\"/\"transports\": [\"$T\"], \"no_server_dns\": true, \"server_pin\"/" guest.json
	: > guest.log
	ip netns exec $G "$BIN" client -config guest.json 2>> guest.log &
	GPID=$!
	PIDS="$PIDS $GPID"
	wait_log guest.log "tunnel up" 100 || fail "$T: guest did not connect with the token"
	grep -q "transport=$T" guest.log || fail "$T: wrong transport"
	ip netns exec $G ping -c 3 -W 2 -q 192.168.78.1 >/dev/null || fail "$T: guest ping through the server"
	GADDR=$(ip -n $G -4 addr show dev snakey0 | sed -n 's/.*inet \([0-9.]*\).*/\1/p')
	[ "$GADDR" != "10.98.0.2" ] && [ -n "$GADDR" ] || fail "$T: guest got address '$GADDR'"
	echo "   guest connected as $GADDR, ping ok"
	# The pass outlives its session for the grace time (6 s here): the
	# guest connects again with the same token, as after a network change.
	stop $GPID
	: > guest.log
	ip netns exec $G "$BIN" client -config guest.json 2>> guest.log &
	GPID=$!
	PIDS="$PIDS $GPID"
	wait_log guest.log "tunnel up" 50 || fail "$T: the guest could not connect again inside the grace time"
	grep -q "pass ended" server.log && fail "$T: the pass ended although the guest came back"
	echo "   reconnected inside the grace time"
	# Gone for longer than the grace time: the pass ends, and the same
	# token must not connect again.
	stop $GPID
	wait_log server.log "pass ended" 150 || fail "$T: pass did not end after the grace time"
	: > guest.log
	ip netns exec $G "$BIN" client -config guest.json 2>> guest.log &
	GPID=$!
	PIDS="$PIDS $GPID"
	sleep 4
	grep -q "tunnel up" guest.log && fail "$T: the token connected after the grace time"
	stop $GPID
	echo "   gone past the grace time: the same token is refused"
	grep -v "pass ended" server.log > server.log.tmp || true; cat server.log.tmp > server.log
	# A new pass, then cancel while connected.
	kill -INT $HPID; wait $HPID 2>/dev/null || true
	: > token
	ip netns exec $I "$BIN" pass issue -config router.json -server 10.98.0.1 -name phone -pin "$GPIN" -mamba-key "$(key guest public)" -hold > token 2> issue.log &
	HPID=$!
	PIDS="$PIDS $HPID"
	wait_log token "snakey-pass:" 50 || fail "$T: no second token"
	"$BIN" pass client -token "$(cat token)" -cert guest.crt -key guest.key -mamba-key "$(key guest private)" > guest.json
	sed -i "s/\"server_pin\"/\"transports\": [\"$T\"], \"no_server_dns\": true, \"server_pin\"/" guest.json
	: > guest.log
	ip netns exec $G "$BIN" client -config guest.json 2>> guest.log &
	GPID=$!
	PIDS="$PIDS $GPID"
	wait_log guest.log "tunnel up" 100 || fail "$T: guest did not connect with a new token"
	ip netns exec $G ping -c 2 -W 2 -q 192.168.78.1 >/dev/null || fail "$T: ping with the new token"
	# Stopping the issuer's hold cancels the pass: the server must end
	# the guest's session and refuse it from then on.
	kill -INT $HPID
	wait $HPID 2>/dev/null || true
	wait_log server.log "pass ended" 50 || fail "$T: server did not end the pass"
	sleep 1
	if ip netns exec $G ping -c 2 -W 1 -q 192.168.78.1 >/dev/null 2>&1; then
		fail "$T: guest still reaches the server after the pass was cancelled"
	fi
	echo "   cancelled: server ended the session, guest cut off"
	stop $GPID
	: > server.log.tmp; grep -v "pass ended" server.log > server.log.tmp || true; cat server.log.tmp > server.log
done

echo "== a token is useless with other keys"
: > token
ip netns exec $I "$BIN" pass issue -config router.json -server 10.98.0.1 -pin "$GPIN" -hold > token 2> issue.log &
HPID=$!
PIDS="$PIDS $HPID"
wait_log token "snakey-pass:" 50 || fail "no token"
"$BIN" keygen -name thief >/dev/null
"$BIN" pass client -token "$(cat token)" -cert thief.crt -key thief.key > thief.json
sed -i 's/"server_pin"/"transports": ["quic"], "no_server_dns": true, "server_pin"/' thief.json
: > guest.log
ip netns exec $G "$BIN" client -config thief.json 2>> guest.log &
TPID=$!
PIDS="$PIDS $TPID"
sleep 4
grep -q "tunnel up" guest.log && fail "another key connected with the token"
echo "   other keys refused"
stop $TPID
stop $HPID
echo "PASS"

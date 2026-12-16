#!/bin/sh
# End-to-end test over real interfaces. Needs Linux, root, iproute2, ping
# and (optionally) iperf3.
#
# It builds two network namespaces joined by a virtual cable, runs a snakey
# server in one and a snakey client in the other, and sends real traffic
# through the tunnel on each transport.
#
#   scripts/e2e.sh [path-to-snakey-binary]
set -eu

BIN=${1:-}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
S=snakey-e2e-srv
C=snakey-e2e-cli
PIDS=""

cleanup() {
	for p in $PIDS; do kill "$p" 2>/dev/null || true; done
	sleep 0.3
	ip netns del $S 2>/dev/null || true
	ip netns del $C 2>/dev/null || true
	rm -rf "/etc/netns/$C"
	rm -rf "$WORK"
}
trap cleanup EXIT

if [ -z "$BIN" ]; then
	BIN=$WORK/snakey
	(cd "$ROOT" && go build -o "$BIN" ./cmd/snakey)
fi

ip netns del $S 2>/dev/null || true
ip netns del $C 2>/dev/null || true
ip netns add $S
ip netns add $C
# The client namespace gets its own resolv.conf: `ip netns exec` mounts
# /etc/netns/<name>/resolv.conf over /etc/resolv.conf, so the client's
# DNS switch changes this file, not the machine's.
RESOLV_ORIG="nameserver 172.31.0.53"
mkdir -p "/etc/netns/$C"
echo "$RESOLV_ORIG" > "/etc/netns/$C/resolv.conf"
ip link add e2e-s netns $S type veth peer name e2e-c netns $C
ip -n $S addr add 172.31.0.1/24 dev e2e-s
ip -n $C addr add 172.31.0.2/24 dev e2e-c
ip -n $S link set e2e-s up
ip -n $C link set e2e-c up
ip -n $S link set lo up
ip -n $C link set lo up
# A stand-in for the network behind the server.
ip -n $S addr add 192.168.77.1/24 dev lo

cd "$WORK"
SPIN=$("$BIN" keygen -name server | sed -n 's/^pin: //p')
CPIN=$("$BIN" keygen -name phone | sed -n 's/^pin: //p')
KNOCK=$("$BIN" knockkey)
"$BIN" mambakey > server.mamba
"$BIN" mambakey > phone.mamba
SMPRIV=$(sed -n 's/^private: *//p' server.mamba)
SMPUB=$(sed -n 's/^public: *//p' server.mamba)
CMPRIV=$(sed -n 's/^private: *//p' phone.mamba)
CMPUB=$(sed -n 's/^public: *//p' phone.mamba)

cat > server.json <<EOF
{
  "identity": {"cert": "server.crt", "key": "server.key"},
  "knock_key": "$KNOCK",
  "quic_listen": "172.31.0.1:443",
  "mamba_listen": "172.31.0.1:7443",
  "mamba_key": "$SMPRIV",
  "cobra_listen": "172.31.0.1:7443",
  "ws_listen": "172.31.0.1:8443",
  "ws_path": "/e2e-secret-path",
  "ws_tls": true,
  "addresses": ["10.99.0.1/24"],
  "routes": ["10.99.0.0/24", "192.168.77.0/24"],
  "dns": ["10.99.0.1"],
  "devices": [{"name": "phone", "pin": "$CPIN", "mamba_key": "$CMPUB", "addresses": ["10.99.0.2"]}]
}
EOF

client_config() { # $1 = transport
	cat > client.json <<EOF
{
  "identity": {"cert": "phone.crt", "key": "phone.key"},
  "server_pin": "$SPIN",
  "transports": ["$1"],
  "quic": {"addr": "172.31.0.1:443", "server_name": "snakey.test", "knock_key": "$KNOCK"},
  "ws": {"url": "wss://172.31.0.1:8443/e2e-secret-path", "pin_outer": true},
  "mamba": {"addr": "172.31.0.1:7443", "server_key": "$SMPUB", "key": "$CMPRIV"},
  "cobra": {"addr": "172.31.0.1:7443"}
}
EOF
}

fail() { echo "FAIL: $*"; echo "--- server log"; cat server.log; echo "--- client log"; cat client.log 2>/dev/null || true; exit 1; }

HAVE6=no
if [ -d /proc/sys/net/ipv6 ]; then HAVE6=yes; fi
blocked() { # $1 = address: is it sent into the tunnel interface or dropped?
	ip -n $C route get "$1" 2>&1 | grep -Eq "dev snakey0|blackhole"
}
wait_log() { # $1 = text, $2 = how many times, $3 = tenths of a second
	i=0
	until [ "$(grep -c "$1" client.log 2>/dev/null)" -ge "$2" ]; do
		i=$((i + 1))
		[ $i -lt "$3" ] || return 1
		sleep 0.1
	done
}

# Kill switch before the first connection. The server is not running yet.
echo "== kill switch from the start"
client_config quic
: > client.log # empty it here: a background job opens its file later
ip netns exec $C "$BIN" client -config client.json 2>> client.log &
CPID=$!
PIDS="$PIDS $CPID"
wait_log "kill switch on before connecting" 1 50 || fail "kill switch: not on at start"
grep -q "first run" client.log || fail "kill switch: a first run did not say it blocks everything"
blocked 8.8.8.8 || fail "kill switch: IPv4 can leave before the first connection"
if [ $HAVE6 = yes ]; then
	blocked 2001:db8::1 || fail "kill switch: IPv6 can leave before the first connection"
fi
echo "   first run, server unreachable: everything blocked"
: > server.log # empty it here: a background job opens its file later
ip netns exec $S "$BIN" server -config server.json 2>> server.log &
SPID=$!
PIDS="$PIDS $SPID"
wait_log "tunnel up" 1 300 || fail "kill switch: the client did not connect once the server was there"
ip netns exec $C ping -c 2 -W 2 -q 192.168.77.1 >/dev/null || fail "kill switch: ping after the first connection"
# This server routes two networks only, so the rest is the client's own again.
if blocked 8.8.8.8; then fail "kill switch: still blocking everything after a split-tunnel server connected"; fi
kill $CPID
wait $CPID 2>/dev/null || true
[ -s client.state.json ] || fail "kill switch: no state was saved"
# Second start, server gone again: the client blocks what the tunnel carried.
kill $SPID
wait $SPID 2>/dev/null || true
: > client.log # empty it here: a background job opens its file later
ip netns exec $C "$BIN" client -config client.json 2>> client.log &
CPID=$!
PIDS="$PIDS $CPID"
wait_log "kill switch on before connecting" 1 50 || fail "kill switch: not on at the second start"
grep -q "last time" client.log || fail "kill switch: the second start did not use the saved routes"
blocked 192.168.77.1 || fail "kill switch: the tunnel's network is reachable outside the tunnel at start"
if blocked 8.8.8.8; then fail "kill switch: a split tunnel blocks everything at the second start"; fi
kill $CPID
wait $CPID 2>/dev/null || true
echo "   later runs: the tunnel's own routes blocked from the start"
: > server.log # empty it here: a background job opens its file later
ip netns exec $S "$BIN" server -config server.json 2>> server.log &
SPID=$!
PIDS="$PIDS $SPID"
sleep 1

for T in quic ws mamba cobra; do
	echo "== transport: $T"
	client_config $T
	: > client.log # empty it here: a background job opens its file later
	ip netns exec $C "$BIN" client -config client.json 2>> client.log &
	CPID=$!
	PIDS="$PIDS $CPID"
	i=0
	until grep -q "tunnel up" client.log 2>/dev/null; do
		i=$((i + 1))
		[ $i -lt 100 ] || fail "$T: the tunnel did not come up"
		sleep 0.1
	done
	grep -q "transport=$T" client.log || fail "$T: wrong transport in use"
	# The server announces 10.99.0.1 as DNS; the client uses it.
	wait_log "system DNS switched" 1 30 || fail "$T: the system's DNS was not switched"
	grep -q "^nameserver 10.99.0.1$" "/etc/netns/$C/resolv.conf" || fail "$T: resolv.conf does not name the server's DNS"
	grep -q "172.31.0.53" "/etc/netns/$C/resolv.conf" && fail "$T: the old resolver is still in resolv.conf"
	echo "   system DNS: the server's (10.99.0.1)"

	ip netns exec $C ping -c 3 -W 2 -q 10.99.0.1 >/dev/null || fail "$T: ping to the server's tunnel address"
	ip netns exec $C ping -c 3 -W 2 -q 192.168.77.1 >/dev/null || fail "$T: ping to the network behind the server"
	# A full-MTU packet with "don't fragment" must pass: 1252 + 28 = 1280.
	ip netns exec $C ping -c 2 -W 2 -q -M do -s 1252 192.168.77.1 >/dev/null || fail "$T: full-MTU packet"
	# One byte more must be refused locally (the interface MTU is 1280).
	if ip netns exec $C ping -c 1 -W 1 -q -M do -s 1253 192.168.77.1 >/dev/null 2>&1; then
		fail "$T: a packet above the MTU passed"
	fi
	echo "   ping ok (tunnel address, routed network, full MTU)"

	if command -v iperf3 >/dev/null; then
		ip netns exec $S iperf3 -s -1 -B 192.168.77.1 >/dev/null 2>&1 &
		PIDS="$PIDS $!"
		sleep 0.5
		ip netns exec $C iperf3 -c 192.168.77.1 -t 3 -f m 2>&1 | awk '/receiver/ {print "   TCP through the tunnel: " $7 " " $8}' || fail "$T: iperf3"
	fi

	kill $CPID
	wait $CPID 2>/dev/null || true
	# After the client leaves, its routes must be gone and DNS restored.
	if ip -n $C route | grep -q 192.168.77; then fail "$T: routes left behind"; fi
	[ "$(cat "/etc/netns/$C/resolv.conf")" = "$RESOLV_ORIG" ] || fail "$T: resolv.conf not restored"
done

# A client that is killed outright cannot restore DNS; its next start must
# bring back the settings from before snakey, not snakey's own.
echo "== DNS after a crash"
client_config quic
: > client.log
ip netns exec $C "$BIN" client -config client.json 2>> client.log &
CPID=$!
PIDS="$PIDS $CPID"
wait_log "system DNS switched" 1 100 || fail "crash: the system's DNS was not switched"
kill -9 $CPID
wait $CPID 2>/dev/null || true
grep -q "^nameserver 10.99.0.1$" "/etc/netns/$C/resolv.conf" || fail "crash: expected the server's DNS to be left behind"
: > client.log
ip netns exec $C "$BIN" client -config client.json 2>> client.log &
CPID=$!
PIDS="$PIDS $CPID"
wait_log "tunnel up" 1 100 || fail "crash: the tunnel did not come up again"
kill $CPID
wait $CPID 2>/dev/null || true
[ "$(cat "/etc/netns/$C/resolv.conf")" = "$RESOLV_ORIG" ] || fail "crash: resolv.conf not restored to the original"
echo "   the next run put the original resolv.conf back"

# Whole-device mode: the server advertises a default route. The client must
# keep reaching the server outside the tunnel and send everything else in.
echo "== default route through the tunnel"
kill $SPID
wait $SPID 2>/dev/null || true
sed -i 's|"routes": .*|"routes": ["0.0.0.0/0"],|' server.json
: > server.log # empty it here: a background job opens its file later
ip netns exec $S "$BIN" server -config server.json 2>> server.log &
SPID=$!
PIDS="$PIDS $SPID"
sleep 1
client_config quic
: > client.log # empty it here: a background job opens its file later
ip netns exec $C "$BIN" client -config client.json 2>> client.log &
CPID=$!
PIDS="$PIDS $CPID"
i=0
until grep -q "tunnel up" client.log 2>/dev/null; do
	i=$((i + 1))
	[ $i -lt 100 ] || fail "default route: the tunnel did not come up"
	sleep 0.1
done
ip -n $C route get 172.31.0.1 | grep -q "dev e2e-c" || fail "default route: the server is no longer reached directly"
ip -n $C route get 8.8.8.8 | grep -q "dev snakey0" || fail "default route: other traffic does not enter the tunnel"
if [ $HAVE6 = yes ]; then
	blocked 2001:db8::1 || fail "default route: IPv6 goes around a tunnel that carries all IPv4"
	echo "   IPv6 blocked while all IPv4 is tunnelled"
fi
ip netns exec $C ping -c 3 -W 2 -q 192.168.77.1 >/dev/null || fail "default route: ping"
# The tunnel must survive its own routes for longer than a keepalive.
sleep 2
ip netns exec $C ping -c 2 -W 2 -q 192.168.77.1 >/dev/null || fail "default route: ping after a pause"
echo "   ok"

# Kill switch: with the server gone, the client must keep its interface and
# routes, so that traffic meant for the tunnel has nowhere else to go.
echo "== server goes away and comes back"
kill $SPID
wait $SPID 2>/dev/null || true
i=0
until grep -q "tunnel down" client.log; do
	i=$((i + 1))
	[ $i -lt 600 ] || fail "kill switch: the client did not notice the server leaving"
	sleep 0.1
done
ip -n $C route get 8.8.8.8 | grep -q "dev snakey0" || fail "kill switch: traffic can leave outside the tunnel while it is down"
if ip netns exec $C ping -c 1 -W 1 -q 192.168.77.1 >/dev/null 2>&1; then fail "kill switch: traffic passed with the tunnel down"; fi
: > server.log # empty it here: a background job opens its file later
ip netns exec $S "$BIN" server -config server.json 2>> server.log &
SPID=$!
PIDS="$PIDS $SPID"
i=0
until [ "$(grep -c "tunnel up" client.log)" -ge 2 ]; do
	i=$((i + 1))
	[ $i -lt 400 ] || fail "kill switch: the client did not reconnect"
	sleep 0.1
done
ip netns exec $C ping -c 2 -W 2 -q 192.168.77.1 >/dev/null || fail "kill switch: ping after reconnect"
echo "   interface held while down, reconnected by itself: ok"

# Sleep: stop the client process until the server has given the session up,
# as a suspended machine would be, then let it run again. The server has
# dropped the session by then. The client must notice the gap and be back
# within seconds, not after its own idle timeout.
# The server's idle limit is 45 s, counted from the last packet it received
# or from its own first keepalive after that, so it lets go between 45 and
# about 60 s after the client falls silent.
echo "== sleep and wake"
kill -STOP $CPID
i=0
until grep -q "session down" server.log; do
	i=$((i + 1))
	[ $i -lt 90 ] || fail "sleep: the server kept a session that was silent for 90 s"
	sleep 1
done
echo "   the server dropped the silent session after about $i s"
kill -CONT $CPID
i=0
until grep -q "woke from sleep" client.log; do
	i=$((i + 1))
	[ $i -lt 60 ] || fail "sleep: the client did not notice the wake within 6 s"
	sleep 0.1
done
until [ "$(grep -c "tunnel up" client.log)" -ge 3 ]; do
	i=$((i + 1))
	[ $i -lt 100 ] || fail "sleep: no new session within 10 s of waking"
	sleep 0.1
done
ip netns exec $C ping -c 2 -W 2 -q 192.168.77.1 >/dev/null || fail "sleep: ping after wake"
echo "   back $((i / 10)).$((i % 10)) s after waking: ok"

kill $CPID
wait $CPID 2>/dev/null || true
if ip -n $C route | grep -q "172.31.0.1 "; then fail "default route: the host route was left behind"; fi
if ip -n $C link show snakey0 >/dev/null 2>&1; then fail "the interface was left behind after the client stopped"; fi

# The setup wizards: everything below uses only files they wrote.
echo "== setup wizards"
kill $SPID
wait $SPID 2>/dev/null || true
# Server: Viper on UDP 443, Mamba on UDP 7443, Cobra on TCP 7443, Boa (WebSocket) straight to the server on TCP
# 8443, fast path first, default tunnel network, reach 192.168.77.0/24, no
# DNS, no devices made on the server.
printf '%s\n' 1 443 172.31.0.1 y 7443 y 7443 2 8443 "" 1 "" 1 192.168.77.0/24 "" "" |
	"$BIN" setup server -dir wiz-server > wiz-server.out || fail "server wizard"
INVITE=$(grep '^snakey-invite:' wiz-server.out)
[ -n "$INVITE" ] || fail "the server wizard printed no invite"
# Four devices set themselves up from the invite: one per protocol.
# Choices: 1 all, 2 Boa only, 3 Mamba only, 4 Cobra only, 5 Viper only.
printf '%s\n' phone "$INVITE" 5 y y | "$BIN" setup client -dir wiz-phone > wiz-phone.out || fail "client wizard (phone)"
printf '%s\n' pad "$INVITE" 2 y y | "$BIN" setup client -dir wiz-pad > wiz-pad.out || fail "client wizard (pad)"
printf '%s\n' box "$INVITE" 3 y y | "$BIN" setup client -dir wiz-box > wiz-box.out || fail "client wizard (box)"
printf '%s\n' cat "$INVITE" 4 y y | "$BIN" setup client -dir wiz-cat > wiz-cat.out || fail "client wizard (cat)"
for D in phone pad box cat; do
	# One paste of the device code brings the pin and the Mamba key.
	CODE=$(grep -o 'snakey-device:[A-Za-z0-9_-]*' wiz-$D.out | head -1)
	[ -n "$CODE" ] || fail "the client wizard ($D) printed no device code"
	printf '%s\n' "$CODE" | "$BIN" device add -dir wiz-server -name $D > wiz-add-$D.out || fail "device add $D"
	grep -q '^snakey-invite:' wiz-add-$D.out || fail "device add $D did not show the invite"
done
"$BIN" device list -dir wiz-server | grep -q pad || fail "device list"
: > server.log # empty it here: a background job opens its file later
ip netns exec $S "$BIN" server -config wiz-server/server.json 2>> server.log &
PIDS="$PIDS $!"
sleep 1
for D in phone:quic pad:ws box:mamba cat:cobra; do
	T=${D#*:}
	D=${D%:*}
	: > client.log # empty it here: a background job opens its file later
	ip netns exec $C "$BIN" client -config wiz-$D/client.json 2>> client.log &
	CPID=$!
	PIDS="$PIDS $CPID"
	i=0
	until grep -q "tunnel up" client.log 2>/dev/null; do
		i=$((i + 1))
		[ $i -lt 100 ] || fail "wizard files ($D): the tunnel did not come up"
		sleep 0.1
	done
	grep -q "transport=$T" client.log || fail "wizard files ($D): wrong transport"
	ip netns exec $C ping -c 3 -W 2 -q 192.168.77.1 >/dev/null || fail "wizard files ($D): ping"
	kill $CPID
	wait $CPID 2>/dev/null || true
	echo "   $D over $T: ok"
done

# Server changes while devices are connected: routes and the invite reach
# them in their session (SIGHUP reloads the server), and a new tunnel
# address makes them connect again with it. Before, a Mamba device kept its
# old address after such a change, and its packets were dropped.
echo "== server changes reach connected devices"
SRVPID=$(pgrep -f "server -config wiz-server/server.json" | head -1)
edit_json() { python3 -c "import json,sys; p=sys.argv[1]; c=json.load(open(p)); exec(sys.argv[2]); json.dump(c, open(p,'w'), indent=2)" "$@"; }
if command -v python3 >/dev/null; then
	for D in phone:quic pad:ws box:mamba cat:cobra; do
		T=${D#*:}
		D=${D%:*}
		: > client.log
		ip netns exec $C "$BIN" client -config wiz-$D/client.json 2>> client.log &
		CPID=$!
		PIDS="$PIDS $CPID"
		wait_log "tunnel up" 1 100 || fail "changes ($D): the tunnel did not come up"
		sleep 0.5 # the client's "I take updates" reaches the server
		# A route to one more network.
		edit_json wiz-server/server.json "c['routes'].append('192.168.78.0/24')"
		kill -HUP $SRVPID
		i=0
		until ip -n $C route | grep -q 192.168.78.0/24; do
			i=$((i + 1))
			[ $i -lt 50 ] || fail "changes ($D over $T): the new route did not reach the device"
			sleep 0.1
		done
		[ "$(grep -c 'tunnel up' client.log)" = 1 ] || fail "changes ($D over $T): the route change cost a reconnect"
		ip netns exec $C ping -c 2 -W 2 -q 192.168.77.1 >/dev/null || fail "changes ($D over $T): ping after the route change"
		echo "   $D over $T: new route in place, same session"
		edit_json wiz-server/server.json "c['routes'].remove('192.168.78.0/24')"
		kill -HUP $SRVPID
		i=0
		while ip -n $C route | grep -q 192.168.78.0/24; do
			i=$((i + 1))
			[ $i -lt 50 ] || fail "changes ($D over $T): the removed route stayed"
			sleep 0.1
		done
		# A new tunnel address: the device connects again and uses it.
		OLDADDR=$(python3 -c "import json; c=json.load(open('wiz-server/server.json')); print([d for d in c['devices'] if d['name']=='$D'][0]['addresses'][0])")
		"$BIN" device address -dir wiz-server -no-restart $D 10.99.0.200 > /dev/null || fail "device address $D"
		kill -HUP $SRVPID
		wait_log "tunnel up" 2 150 || fail "changes ($D over $T): no reconnect after the address change"
		i=0
		until ip -n $C addr show snakey0 | grep -q 10.99.0.200; do
			i=$((i + 1))
			[ $i -lt 50 ] || fail "changes ($D over $T): the interface did not get the new address"
			sleep 0.1
		done
		ip netns exec $C ping -c 2 -W 2 -q 192.168.77.1 >/dev/null || fail "changes ($D over $T): ping from the new address"
		echo "   $D over $T: new address after a reconnect, traffic flows"
		"$BIN" device address -dir wiz-server -no-restart $D "$OLDADDR" > /dev/null
		kill -HUP $SRVPID
		wait_log "tunnel up" 3 150 || fail "changes ($D over $T): no reconnect after the address went back"
		kill $CPID
		wait $CPID 2>/dev/null || true
	done
	# A changed invite (here Viper moved to another port) is saved into the
	# config of a connected device.
	: > client.log
	ip netns exec $C "$BIN" client -config wiz-box/client.json 2>> client.log &
	CPID=$!
	PIDS="$PIDS $CPID"
	wait_log "tunnel up" 1 100 || fail "invite: the tunnel did not come up"
	sleep 0.5
	edit_json wiz-server/endpoints.json "c['quic_addr']='172.31.0.1:4443'"
	kill -HUP $SRVPID
	wait_log "saved the server's new invite" 1 50 || fail "invite: the device did not save the new invite"
	grep -q '172.31.0.1:4443' wiz-box/client.json || fail "invite: the config file does not have the new address"
	[ "$(grep -c 'tunnel up' client.log)" = 1 ] || fail "invite: the change cost a reconnect"
	echo "   box: new invite saved, same session"
	kill $CPID
	wait $CPID 2>/dev/null || true
fi

# The fast path must be silent to a stranger: a plain UDP probe gets no reply.
if command -v python3 >/dev/null; then
	ip netns exec $C python3 - <<'EOF' || fail "Viper or Mamba answered a stranger"
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(1)
import os
probes = [b"\x00" * 1200, b"\xc0\x00\x00\x00\x01\x08" + b"A" * 8 + b"\x08" + b"B" * 8 + b"\x00" * 1180,
          os.urandom(185), os.urandom(60), os.urandom(1300)]
for port in (443, 7443):
    for probe in probes:
        s.sendto(probe, ("172.31.0.1", port))
        try:
            s.recvfrom(2000)
            print("answered on port", port)
            sys.exit(1)
        except socket.timeout:
            pass
EOF
	echo "== Viper and Mamba silent to probes: ok"
fi
echo "PASS"

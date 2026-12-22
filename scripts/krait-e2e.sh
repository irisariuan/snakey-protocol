#!/bin/sh
# End-to-end test of Krait through two home routers. Needs Linux, root,
# iproute2, ping, iptables, openssl and (optionally) iperf3.
#
#   server --- home router ---+--- "internet" ---+--- other router --- client
#                             meeting point + STUN
#
# Both routers translate addresses (NAT) and drop whatever comes in
# uninvited; neither forwards a port. Both homes even use the same
# 192.168.1.0/24.
#
#   scripts/krait-e2e.sh [path-to-snakey-binary]
set -eu

BIN=${1:-}
# The namespaces reach nothing of this machine, its web proxy included.
unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy ALL_PROXY all_proxy
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
S=snakey-ke-srv  # the server, at home
RS=snakey-ke-rs  # its router
W=snakey-ke-www  # the internet, with the meeting point
RC=snakey-ke-rc  # the client's router
C=snakey-ke-cli  # the client
N=snakey-ke-near # a second client, in the server's home
ALL="$S $RS $W $RC $C $N"
PIDS=""

cleanup() {
	for p in $PIDS; do kill "$p" 2>/dev/null || true; done
	sleep 0.3
	for n in $ALL; do ip netns del $n 2>/dev/null || true; done
	rm -rf "$WORK" "/etc/netns/$C"
}
trap cleanup EXIT

if [ -z "$BIN" ]; then
	BIN=$WORK/snakey
	(cd "$ROOT" && go build -o "$BIN" ./cmd/snakey)
fi

# `ip netns exec` puts this over /etc/resolv.conf, so the client's DNS switch
# stays off the machine's own file.
mkdir -p "/etc/netns/$C"
echo "nameserver 172.31.0.53" > "/etc/netns/$C/resolv.conf"
for n in $ALL; do ip netns del $n 2>/dev/null || true; ip netns add $n; ip -n $n link set lo up; done

# A switch in the server's home, for the server and the second client.
ip -n $RS link add lan type bridge
ip -n $RS link set lan up
link() { # $1 ns, $2 dev, $3 ns, $4 dev
	ip link add "$2" netns "$1" type veth peer name "$4" netns "$3"
	ip -n "$1" link set "$2" up
	ip -n "$3" link set "$4" up
}
link $S eth0 $RS lan-s
link $N eth0 $RS lan-n
ip -n $RS link set lan-s master lan
ip -n $RS link set lan-n master lan
link $C eth0 $RC lan
link $RS wan $W w-s
link $RC wan $W w-c
ip -n $S addr add 192.168.1.10/24 dev eth0
ip -n $N addr add 192.168.1.20/24 dev eth0
ip -n $C addr add 192.168.1.30/24 dev eth0
ip -n $RS addr add 192.168.1.1/24 dev lan
ip -n $RC addr add 192.168.1.1/24 dev lan
for n in $S $N $C; do ip -n $n route add default via 192.168.1.1; done
ip -n $RS addr add 198.51.100.2/24 dev wan
ip -n $W addr add 198.51.100.1/24 dev w-s
ip -n $RS route add default via 198.51.100.1
ip -n $RC addr add 203.0.113.2/24 dev wan
ip -n $W addr add 203.0.113.1/24 dev w-c
ip -n $RC route add default via 203.0.113.1
ip -n $W addr add 192.0.2.10/32 dev lo # the meeting point
# The network behind the server.
ip -n $S addr add 192.168.77.1/24 dev lo
for n in $RS $W $RC; do ip netns exec $n sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'; done

nat() { # $1 = router, $2 = extra option for MASQUERADE
	ip netns exec "$1" iptables -t nat -F
	ip netns exec "$1" iptables -t nat -A POSTROUTING -o wan -j MASQUERADE ${2:-}
}
for r in $RS $RC; do
	nat $r
	# What a home router does with uninvited packets.
	for chain in INPUT FORWARD; do
		ip netns exec $r iptables -A $chain -i wan -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
		ip netns exec $r iptables -A $chain -i wan -j DROP
	done
done

cd "$WORK"
SPIN=$("$BIN" keygen -name server | sed -n 's/^pin: //p')
CPIN=$("$BIN" keygen -name phone | sed -n 's/^pin: //p')
"$BIN" mambakey > server.mamba
"$BIN" mambakey > phone.mamba
key() { sed -n "s/^$2: *//p" "$1.mamba"; }
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 \
	-subj /CN=meet -addext subjectAltName=IP:192.0.2.10 -keyout meet.key -out meet.crt 2>/dev/null
export SSL_CERT_FILE="$WORK/meet.crt"

server_config() { # $1 = routes, $2 = DNS server for the devices
	cat > server.json <<EOF
{
  "identity": {"cert": "server.crt", "key": "server.key"},
  "mamba_key": "$(key server private)",
  "krait": {"meet": "https://192.0.2.10", "stun": ["192.0.2.10:3478"]},
  "addresses": ["10.99.0.1/24"],
  "routes": [$1],
  "dns": [$2],
  "devices": [{"name": "phone", "pin": "$CPIN", "mamba_key": "$(key phone public)", "addresses": ["10.99.0.2"]}]
}
EOF
}

fail() {
	echo "FAIL: $*"
	for f in meet server client; do echo "--- $f log"; cat $f.log 2>/dev/null || true; done
	exit 1
}
wait_log() { # $1 = file, $2 = text, $3 = how many times, $4 = tenths of a second
	i=0
	until [ "$(grep -c "$2" "$1" 2>/dev/null)" -ge "$3" ]; do
		i=$((i + 1))
		[ $i -lt "$4" ] || return 1
		sleep 0.1
	done
}
start_meet() {
	: > meet.log
	ip netns exec $W "$BIN" meet -listen 192.0.2.10:443 -cert meet.crt -key meet.key -stun :3478 -room "$ROOM" 2>> meet.log &
	MPID=$!
	PIDS="$PIDS $MPID"
	wait_log meet.log "meeting point listening" 1 50 || fail "the meeting point did not start"
}
start_server() {
	: > server.log
	ip netns exec $S "$BIN" server -config server.json 2>> server.log &
	SPID=$!
	PIDS="$PIDS $SPID"
}
start_client() { # $1 = namespace
	: > client.log
	ip netns exec "$1" "$BIN" client -config client.json 2>> client.log &
	CPID=$!
	PIDS="$PIDS $CPID"
}
stop() {
	kill "$1"
	wait "$1" 2>/dev/null || true
}
ping_home() { ip netns exec "$1" ping -c 2 -i 0.3 -W 2 -q 192.168.77.1 >/dev/null; }

server_config '"10.99.0.0/24", "192.168.77.0/24"' ""
# The server names its room when it starts; the meeting point is not there yet.
start_server
wait_log server.log "Krait on" 1 50 || fail "the server did not start"
ROOM=$(sed -n 's/.*Krait on.* room=\([0-9a-f]*\).*/\1/p' server.log)
[ ${#ROOM} = 64 ] || fail "the server did not say its room"
cat > client.json <<EOF
{
  "identity": {"cert": "phone.crt", "key": "phone.key"},
  "server_pin": "$SPIN",
  "krait": {"meet": "https://192.0.2.10", "room": "$ROOM", "stun": ["192.0.2.10:3478"],
            "server_key": "$(key server public)", "key": "$(key phone private)"}
}
EOF

echo "== two home routers, no port forwarded"
start_meet
wait_log server.log "waiting at the meeting point" 1 200 || fail "the server did not find the meeting point"
start_client $C
wait_log client.log "tunnel up" 1 200 || fail "no tunnel through two routers"
grep -q "transport=krait" client.log || fail "wrong transport"
ping_home $C || fail "ping"
ip netns exec $C ping -c 1 -W 2 -q -M do -s 1252 192.168.77.1 >/dev/null || fail "full-MTU packet"
echo "   connected; ping ok"

echo "== the traffic is direct: the meeting point can go away"
stop $MPID
if command -v iperf3 >/dev/null; then
	ip netns exec $S iperf3 -s -1 -B 192.168.77.1 >/dev/null 2>&1 &
	PIDS="$PIDS $!"
	sleep 0.5
	ip netns exec $C iperf3 -c 192.168.77.1 -t 3 -f m 2>&1 | awk '/receiver/ {print "   TCP through the tunnel: " $7 " " $8}'
fi
ping_home $C || fail "ping without the meeting point"
[ "$(grep -c "tunnel up" client.log)" = 1 ] || fail "the tunnel did not last without the meeting point"
start_meet
wait_log server.log "waiting at the meeting point" 2 200 || fail "the server did not come back to the meeting point"
echo "   ok; the server came back to the meeting point by itself"
stop $CPID

echo "== the client in the server's own home"
start_client $N
wait_log client.log "tunnel up" 1 200 || fail "no tunnel inside the home"
ping_home $N || fail "ping inside the home"
# Straight over the home network, not out to the router and back.
before=$(ip netns exec $RS cat /sys/class/net/wan/statistics/tx_packets)
ip netns exec $N ping -c 20 -i 0.01 -W 2 -q 192.168.77.1 >/dev/null || fail "ping inside the home"
after=$(ip netns exec $RS cat /sys/class/net/wan/statistics/tx_packets)
[ $((after - before)) -lt 20 ] || fail "the traffic leaves the home"
stop $CPID
echo "   direct on the home network"

echo "== all traffic through the tunnel, and the server restarts"
stop $SPID
# The server's own home address as DNS: in the client's network, which has
# the same numbers, that address is another machine's.
server_config '"0.0.0.0/0"' '"192.168.1.10"'
start_server
wait_log server.log "waiting at the meeting point" 1 200 || fail "the server did not find the meeting point"
start_client $C
wait_log client.log "tunnel up" 1 200 || fail "no tunnel"
ping_home $C || fail "ping"
home_dns() { grep -q "^nameserver 192.168.1.10$" "/etc/netns/$C/resolv.conf"; }
wait_log client.log "system DNS switched" 1 30 && home_dns || fail "the server's DNS is not used"
blocked() { ip -n $C route get "$1" 2>&1 | grep -Eq "dev snakey0|blackhole"; }
blocked 192.0.2.99 || fail "other traffic goes around the tunnel"
stop $SPID
# While the client looks for the server, nothing else may leave.
i=0
while [ $i -lt 30 ]; do
	blocked 192.0.2.99 || fail "kill switch: traffic can leave while the server is away"
	i=$((i + 1))
	sleep 0.1
done
start_server
wait_log client.log "tunnel up" 2 600 || fail "the client did not come back after the server's restart"
ping_home $C || fail "ping after the server's restart"
if grep -q "not using a DNS server" client.log || ! home_dns; then
	fail "the DNS changed although nothing answered on that address"
fi
blocked 192.0.2.99 || fail "kill switch: traffic can leave after the reconnect"
stop $CPID
echo "   kill switch held; the client met the server again"

# Routers that give every connection another port cannot be passed without
# a relay. The client must say so and go on to its other protocols.
echo "== two routers that change ports for every connection"
nat $RS --random
nat $RC --random
stop $SPID
start_server
wait_log server.log "waiting at the meeting point" 1 200 || fail "the server did not find the meeting point"
start_client $C
wait_log client.log "no direct path" 1 200 || fail "a hopeless network was not reported"
if grep -q "tunnel up" client.log; then fail "a tunnel where none should be possible"; fi
stop $CPID
echo "   reported: no direct path"
echo "PASS"

#!/bin/sh
# Throughput and latency of snakey against WireGuard and OpenVPN over
# emulated links. Linux, root. Needs iproute2, ping, iperf3, openssl,
# wireguard-tools (wg), openvpn and Go. wireguard_tcp also needs
# wstunnel (https://github.com/erebe/wstunnel) on PATH or in WSTUNNEL.
#
#   sh bench/run.sh [repetitions] > results.csv
#
# Every tunnel runs in user space here, snakey included: WireGuard as
# wireguard-go, OpenVPN without its kernel module (DCO). Kernel WireGuard
# would use less CPU. Client and server share one machine, so on an
# unlimited link the numbers measure CPU, not the protocols' link use.
set -eu

REPS=${1:-3}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
S=bench-srv
C=bench-cli
PIDS=""
IPERF_T=${IPERF_T:-10}
# STREAMS=N runs N TCP streams at once in each iperf3 test (default 1).
STREAMS=${STREAMS:-1}
# TLS=1 also measures TLS 1.3 throughput (bench/tlsperf), the only
# traffic that passthrough (mamba_pt, cobra_pt) acts on.
TLS=${TLS:-0}

log() { echo "$*" >&2; }
cleanup() {
	stop_all
	# KEEP_LOG=FILE keeps the programs' error output.
	[ -z "${KEEP_LOG:-}" ] || cp "$WORK/bg.log" "$KEEP_LOG" 2>/dev/null || true
	ip netns del $S 2>/dev/null || true
	ip netns del $C 2>/dev/null || true
	rm -rf "$WORK"
}
stop_all() {
	for p in $PIDS; do kill "$p" 2>/dev/null || true; done
	for p in $PIDS; do wait "$p" 2>/dev/null || true; done
	PIDS=""
}
trap cleanup EXIT

cd "$WORK"
(cd "$ROOT" && go build -o "$WORK/snakey" ./cmd/snakey && go build -o "$WORK/linkemu" ./bench/linkemu && go build -o "$WORK/tlsperf" ./bench/tlsperf)
WGGO=$(command -v wireguard-go || true)
if [ -z "$WGGO" ]; then
	(cd "$ROOT" && go build -o "$WORK/wireguard-go" golang.zx2c4.com/wireguard)
	WGGO=$WORK/wireguard-go
fi

# ---- keys
SPIN=$(./snakey keygen -name server | sed -n 's/^pin: //p')
CPIN=$(./snakey keygen -name phone | sed -n 's/^pin: //p')
KNOCK=$(./snakey knockkey)
./snakey mambakey > server.mamba
./snakey mambakey > phone.mamba
SMPRIV=$(sed -n 's/^private: *//p' server.mamba)
SMPUB=$(sed -n 's/^public: *//p' server.mamba)
CMPRIV=$(sed -n 's/^private: *//p' phone.mamba)
CMPUB=$(sed -n 's/^public: *//p' phone.mamba)
wg genkey > wgs.key; wg pubkey < wgs.key > wgs.pub
wg genkey > wgc.key; wg pubkey < wgc.key > wgc.pub
umask 077
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout ca.key -out ca.crt -days 2 -subj /CN=ca 2>/dev/null
for n in srv cli; do
	eku=serverAuth
	[ $n = cli ] && eku=clientAuth
	openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout $n.key -out $n.csr -subj /CN=$n 2>/dev/null
	printf 'extendedKeyUsage=%s\nkeyUsage=digitalSignature\n' $eku > $n.ext
	openssl x509 -req -in $n.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out $n.crt -days 2 -extfile $n.ext 2>/dev/null
done

cat > server.json <<EOF
{
  "identity": {"cert": "server.crt", "key": "server.key"},
  "knock_key": "$KNOCK",
  "quic_listen": "172.31.0.1:443",
  "mamba_listen": "172.31.0.1:7443",
  "mamba_key": "$SMPRIV",
  "cobra_listen": "172.31.0.1:7443",
  "ws_listen": "172.31.0.1:8443",
  "ws_path": "/bench",
  "ws_tls": true,
  "addresses": ["10.99.0.1/24"],
  "devices": [{"name": "phone", "pin": "$CPIN", "mamba_key": "$CMPUB", "addresses": ["10.99.0.2"]}]
}
EOF
# The same server with BBR on the fast path (both directions).
sed 's/"quic_listen"/"congestion": "bbr",\n  "quic_listen"/' server.json > server-bbr.json
for T in quic ws mamba cobra; do
	cat > client-$T.json <<EOF
{
  "identity": {"cert": "phone.crt", "key": "phone.key"},
  "server_pin": "$SPIN",
  "transports": ["$T"],
  "quic": {"addr": "172.31.0.1:443", "knock_key": "$KNOCK"},
  "ws": {"url": "wss://172.31.0.1:8443/bench", "pin_outer": true},
  "mamba": {"addr": "172.31.0.1:7443", "server_key": "$SMPUB", "key": "$CMPRIV"},
  "cobra": {"addr": "172.31.0.1:7443"},
  "no_kill_switch": true
}
EOF
done
sed 's/"knock_key": "\([^"]*\)"}/"knock_key": "\1", "congestion": "bbr"}/' client-quic.json > client-quic_bbr.json
# Mamba without UDP offload (GSO/GRO), both ends.
sed 's/"mamba_listen"/"mamba_no_offload": true,\n  "mamba_listen"/' server.json > server-nooff.json
sed '/"mamba":/s/"key": "\([^"]*\)"}/"key": "\1", "no_offload": true}/' client-mamba.json > client-mamba_nooff.json
# Cobra with the kernel's BBR on both ends' TCP connections.
sed 's/"cobra_listen"/"cobra_congestion": "bbr",\n  "cobra_listen"/' server.json > server-cobra_bbr.json
sed 's/"cobra": {"addr": "\([^"]*\)"}/"cobra": {"addr": "\1", "congestion": "bbr"}/' client-cobra.json > client-cobra_bbr.json

bg() { # run in background, remember the pid
	"$@" > /dev/null 2>> "$WORK/bg.log" &
	PIDS="$PIDS $!"
}

# Passthrough on Mamba and Cobra (opt-in; server and client).
sed 's/"cobra_listen"/"passthrough": true,\n  "cobra_listen"/' server.json > server-pt.json
for T in mamba cobra; do
	sed 's/"no_kill_switch": true/"no_kill_switch": true,\n  "passthrough": true/' client-$T.json > client-${T}_pt.json
done

# ---- tunnels. server_<name> starts the server side and returns once it
# listens; client_<name> starts the client side. Connect time is measured
# from the client start only. TARGET is the server's address in the tunnel.
wait_for() { # wait until a command succeeds, 20 ms steps, 10 s at most
	n=0
	until "$@" > /dev/null 2>&1; do
		n=$((n + 1)); [ $n -gt 500 ] && return 1
		sleep 0.02
	done
}
listening() { ip netns exec $S ss -lnH "$@" | grep -q .; }
listening_cli() { ip netns exec $C ss -lnH "$@" | grep -q .; }
server_none() { TARGET=172.31.0.1; }
client_none() { :; }
server_snakey() { # $1 = config file
	bg ip netns exec $S ./snakey server -config "${1:-server.json}"
	wait_for listening -u sport = :443
	wait_for listening -t sport = :8443
	wait_for listening -u sport = :7443
	wait_for listening -t sport = :7443
	TARGET=10.99.0.1
}
server_quic() { server_snakey; }
server_ws() { server_snakey; }
server_mamba() { server_snakey; }
client_mamba() { bg ip netns exec $C ./snakey client -config client-mamba.json; }
server_mamba_nooff() { server_snakey server-nooff.json; }
client_mamba_nooff() { bg ip netns exec $C ./snakey client -config client-mamba_nooff.json; }
client_quic() { bg ip netns exec $C ./snakey client -config client-quic.json; }
client_ws() { bg ip netns exec $C ./snakey client -config client-ws.json; }
server_quic_bbr() { server_snakey server-bbr.json; }
server_cobra() { server_snakey; }
client_cobra() { bg ip netns exec $C ./snakey client -config client-cobra.json; }
server_cobra_bbr() { server_snakey server-cobra_bbr.json; }
client_cobra_bbr() { bg ip netns exec $C ./snakey client -config client-cobra_bbr.json; }
server_mamba_pt() { server_snakey server-pt.json; }
client_mamba_pt() { bg ip netns exec $C ./snakey client -config client-mamba_pt.json; }
server_cobra_pt() { server_snakey server-pt.json; }
client_cobra_pt() { bg ip netns exec $C ./snakey client -config client-cobra_pt.json; }
client_quic_bbr() {
	# SNAKEY_BBR_DEBUG=1 prints BBR's phases to BBR_LOG.
	ip netns exec $C ./snakey client -config client-quic_bbr.json >> "${BBR_LOG:-/dev/null}" 2>> "$WORK/bg.log" &
	PIDS="$PIDS $!"
}
server_wireguard() {
	ip netns exec $S env WG_PROCESS_FOREGROUND=1 "$WGGO" wgs 2>> bg.log &
	PIDS="$PIDS $!"
	wait_for ip -n $S link show wgs
	ip netns exec $S wg set wgs private-key wgs.key listen-port 51820 peer "$(cat wgc.pub)" allowed-ips 10.98.0.2/32
	ip -n $S addr add 10.98.0.1/24 dev wgs
	ip -n $S link set wgs up
	TARGET=10.98.0.1
}
client_wireguard() { # $1 = endpoint
	ip netns exec $C env WG_PROCESS_FOREGROUND=1 "$WGGO" wgc 2>> bg.log &
	PIDS="$PIDS $!"
	wait_for ip -n $C link show wgc
	ip netns exec $C wg set wgc private-key wgc.key peer "$(cat wgs.pub)" endpoint "${1:-172.31.0.1:51820}" allowed-ips 10.98.0.0/24
	ip -n $C addr add 10.98.0.2/24 dev wgc
	ip -n $C link set wgc up
}
# WireGuard has no TCP mode; "wireguard_tcp" carries its UDP packets
# over one TCP connection with wstunnel (plain ws://, as WireGuard
# already encrypts). It is WireGuard plus a wrapper, not a WireGuard mode.
WSTUNNEL=${WSTUNNEL:-$(command -v wstunnel || true)}
server_wireguard_tcp() {
	server_wireguard
	bg ip netns exec $S "$WSTUNNEL" server ws://172.31.0.1:8080
	wait_for listening -t sport = :8080
}
client_wireguard_tcp() {
	bg ip netns exec $C "$WSTUNNEL" client -L 'udp://127.0.0.1:51821:127.0.0.1:51820?timeout_sec=0' ws://172.31.0.1:8080
	wait_for listening_cli -u sport = :51821
	client_wireguard 127.0.0.1:51821
}
OVPN="--dev-type tun --topology p2p --data-ciphers AES-256-GCM --disable-dco --ca ca.crt --verb 1 --ping 10 --ping-exit 60"
server_openvpn() { # $1 = udp | tcp
	if [ "$1" = tcp ]; then p=tcp-server; l="-t"; else p=udp; l="-u"; fi
	bg ip netns exec $S openvpn $OVPN --dev ovs --proto $p --lport 1194 --ifconfig 10.97.0.1 10.97.0.2 \
		--tls-server --dh none --cert srv.crt --key srv.key
	wait_for listening $l sport = :1194
	TARGET=10.97.0.1
}
client_openvpn() {
	p=udp; [ "$1" = tcp ] && p=tcp-client
	bg ip netns exec $C openvpn $OVPN --dev ovc --proto $p --remote 172.31.0.1 1194 --nobind --ifconfig 10.97.0.2 10.97.0.1 \
		--tls-client --remote-cert-tls server --cert cli.crt --key cli.key
}
server_openvpn_udp() { server_openvpn udp; }
client_openvpn_udp() { client_openvpn udp; }
server_openvpn_tcp() { server_openvpn tcp; }
client_openvpn_tcp() { client_openvpn tcp; }

# ---- conditions: name rate(Mbit/s, 0 = none) one-way-delay loss
CONDITIONS="
clean 0 0ms 0
fiber 200 5ms 0
far 50 30ms 0.01
lossy 20 50ms 0.03
"
# ONLY="far lossy" limits the run to those links.
TUNNELS=${TUNNELS:-"none mamba mamba_nooff mamba_pt cobra cobra_bbr cobra_pt quic quic_bbr ws wireguard wireguard_tcp openvpn_udp openvpn_tcp"}

echo "condition,tunnel,rep,connect_ms,idle_rtt_ms,loaded_rtt_ms,down_mbps,up_mbps,tls_down_mbps,tls_up_mbps"
# A redirected loop (not a pipe) runs in this shell, so cleanup sees the
# PIDS it started when a step fails.
while read -r COND RATE DELAY LOSS; do
	[ -n "$COND" ] || continue
	case " ${ONLY:-$COND} " in *" $COND "*) ;; *) continue ;; esac
	for TUN in $TUNNELS; do
		for REP in $(seq "$REPS"); do
			ip netns add $S
			ip netns add $C
			for N in $S $C; do
				ip -n $N link set lo up
				# quic-go asks for 7 MB socket buffers and warns
				# when it cannot get them; give every tunnel the
				# same larger limit.
				ip netns exec $N sysctl -q -w net.core.rmem_max=7500000 net.core.wmem_max=7500000 2>/dev/null || true
			done
			: > emu.out # empty it here: a background job opens its file later
			"$WORK/linkemu" -ns-a $S -ns-b $C -rate "$RATE" -delay "$DELAY" -loss "$LOSS" > emu.out 2>> bg.log &
			EMU=$!
			until grep -q ready emu.out 2>/dev/null; do sleep 0.05; done

			server_$TUN
			T0=$(date +%s%N)
			client_$TUN
			i=0
			# Until the tunnel's route exists ping fails at once, so
			# poll every 20 ms; once it exists a reply takes one RTT.
			until ip netns exec $C ping -c 1 -W 1 -q $TARGET > /dev/null 2>&1; do
				i=$((i + 1))
				if [ $i -gt 1500 ]; then log "FAIL: $TUN under $COND did not come up"; tail -20 bg.log >&2; exit 1; fi
				sleep 0.02
			done
			CONNECT=$(( ($(date +%s%N) - T0) / 1000000 ))

			IDLE=$(ip netns exec $C ping -c 20 -i 0.1 -q $TARGET | awk -F/ '/rtt/ {print $5}')
			# Two one-shot iperf3 servers on separate ports, one per
			# direction, so the second test never meets the first.
			ip netns exec $S iperf3 -s -D -1 -p 5201 > /dev/null 2>&1 || true
			ip netns exec $S iperf3 -s -D -1 -p 5202 > /dev/null 2>&1 || true
			wait_for listening -t sport = :5202
			# Download: the server sends, as when a device fetches
			# through its tunnel. Ping alongside shows queueing delay.
			ip netns exec $C ping -i 0.2 -w $IPERF_T -q $TARGET > loaded.out 2>/dev/null &
			PP=$!
			DOWN=$(ip netns exec $C iperf3 -c $TARGET -p 5201 -R -t $IPERF_T -P "$STREAMS" -J 2>/dev/null | tee down.json |
				python3 -c 'import json,sys; print(round(json.load(sys.stdin)["end"]["sum_received"]["bits_per_second"]/1e6,1))' || echo 0)
			wait $PP || true
			LOADED=$(awk -F/ '/rtt/ {print $5}' loaded.out)
			UP=$(ip netns exec $C iperf3 -c $TARGET -p 5202 -t $IPERF_T -P "$STREAMS" -J 2>/dev/null |
				python3 -c 'import json,sys; print(round(json.load(sys.stdin)["end"]["sum_received"]["bits_per_second"]/1e6,1))' || echo 0)

			TDOWN= TUP=
			if [ "$TLS" = 1 ]; then
				bg ip netns exec $S ./tlsperf -s -l "$TARGET:5301"
				wait_for listening -t sport = :5301
				TDOWN=$(ip netns exec $C ./tlsperf -c "$TARGET:5301" -dir down -t $IPERF_T -P "$STREAMS" 2>> bg.log || echo 0)
				TUP=$(ip netns exec $C ./tlsperf -c "$TARGET:5301" -dir up -t $IPERF_T -P "$STREAMS" 2>> bg.log || echo 0)
			fi

			echo "$COND,$TUN,$REP,$CONNECT,${IDLE:-},${LOADED:-},$DOWN,$UP,$TDOWN,$TUP"
			log "$COND $TUN #$REP: connect ${CONNECT} ms, rtt ${IDLE} ms (loaded ${LOADED}), down $DOWN, up $UP Mbit/s${TDOWN:+, tls $TDOWN/$TUP}"

			stop_all
			kill $EMU 2>/dev/null; wait $EMU 2>/dev/null || true
			pkill -f "iperf3 -s" 2>/dev/null || true
			ip netns del $S
			ip netns del $C
		done
	done
done <<EOF
$CONDITIONS
EOF

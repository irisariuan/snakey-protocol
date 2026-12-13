#!/bin/sh
# Installs a snakey server as a real system service (systemd on Linux,
# launchd on macOS), checks that it runs, restarts, comes back after being
# killed, and uninstalls cleanly. Run as root on a throwaway machine, such as
# a CI runner: it changes the system's services.
#
#   sudo sh scripts/service-test.sh /path/to/snakey
set -eu

BIN=$1
WORK=$(mktemp -d)
trap '"$BIN" service uninstall server >/dev/null 2>&1 || true; rm -rf "$WORK"' EXIT
cd "$WORK"

SPIN=$("$BIN" keygen -name server | sed -n 's/^pin: //p')
CPIN=$("$BIN" keygen -name phone | sed -n 's/^pin: //p')
"$BIN" mambakey > server.mamba
"$BIN" mambakey > phone.mamba
SMPRIV=$(sed -n 's/^private: *//p' server.mamba)
CMPUB=$(sed -n 's/^public: *//p' phone.mamba)
: "$SPIN"
cat > server.json <<EOF
{
  "identity": {"cert": "server.crt", "key": "server.key"},
  "mamba_listen": "127.0.0.1:17443",
  "mamba_key": "$SMPRIV",
  "addresses": ["10.98.0.1/24"],
  "routes": ["10.98.0.0/24"],
  "devices": [{"name": "phone", "pin": "$CPIN", "mamba_key": "$CMPUB", "addresses": ["10.98.0.2"]}]
}
EOF

fail() { echo "FAIL: $*"; "$BIN" service status server || true; logs; exit 1; }
logs() {
	case $(uname) in
	Linux) journalctl -u snakey-server.service --no-pager -n 30 || true ;;
	Darwin) tail -n 30 /var/log/snakey-server.log || true ;;
	esac
}
# pid prints the running server's process id, or nothing.
pid() { pgrep -f "snakey server -config .*/server.json" | head -n 1 || true; }
# wait_pid waits until a server runs whose pid is not $1.
wait_pid() {
	i=0
	while [ $i -lt 30 ]; do
		p=$(pid)
		if [ -n "$p" ] && [ "$p" != "$1" ]; then echo "$p"; return 0; fi
		sleep 1
		i=$((i + 1))
	done
	return 1
}

echo "== install"
"$BIN" service install server -config server.json
P1=$(wait_pid none) || fail "server did not start"
echo "running as $P1"
sleep 3
[ "$(pid)" = "$P1" ] || fail "server did not stay up (it restarts: see the log)"

echo "== status"
"$BIN" service status server

echo "== restart"
"$BIN" service restart server
P2=$(wait_pid "$P1") || fail "restart did not start a new server"
echo "running as $P2"

echo "== killed, comes back"
kill -9 "$P2"
P3=$(wait_pid "$P2") || fail "the service manager did not restart a killed server"
echo "running as $P3"

echo "== install again replaces the definition"
"$BIN" service install server -config server.json
P4=$(wait_pid "$P3") || fail "reinstall did not restart the server"
echo "running as $P4"

echo "== log"
logs

echo "== uninstall"
"$BIN" service uninstall server
sleep 2
[ -z "$(pid)" ] || fail "server still runs after uninstall"
if "$BIN" service status server 2>/dev/null; then fail "status works after uninstall"; fi
echo "PASS"

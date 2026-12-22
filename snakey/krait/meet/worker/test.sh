#!/bin/sh
# Runs the meeting point's tests against the Cloudflare version, in
# Cloudflare's own runtime on this machine. Needs Linux and Node; nothing is deployed.
#
#   snakey/krait/meet/worker/test.sh [path-to-wrangler]
set -eu
cd "$(dirname "$0")"
PORT=${PORT:-8787}
WORK=$(mktemp -d)
export WRANGLER_SEND_METRICS=false CI=1
# In a process group of its own: wrangler starts others, and all must end.
setsid ${1:-npx --yes wrangler@4.177.0} dev --ip 127.0.0.1 --port "$PORT" --persist-to "$WORK" > "$WORK/log" 2>&1 &
PID=$!
trap 'kill -- -$PID 2>/dev/null || true; wait $PID 2>/dev/null || true; rm -rf "$WORK"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
i=0
until curl -s --noproxy '*' -o /dev/null "http://127.0.0.1:$PORT/"; do
	i=$((i + 1))
	if [ $i -gt 120 ] || ! kill -0 $PID 2>/dev/null; then
		cat "$WORK/log"
		exit 1
	fi
	sleep 0.5
done
cd ..
SNAKEY_MEET_URL="http://127.0.0.1:$PORT" go test -count=1 -v . || { cat "$WORK/log"; exit 1; }

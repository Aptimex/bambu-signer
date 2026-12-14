#!/bin/bash
# Container entrypoint: the resident signer (TCP line protocol) plus its REST
# front end. If either process exits, stop the other and exit with its status
# so Docker's restart policy brings the whole service back.
#
#   SIGNER_PORT  TCP line-protocol port (default 4253)
#   REST_PORT    HTTP port (default 8253); set REST_ENABLED=0 to skip the REST server
#
# `docker-entrypoint.sh healthcheck` is the image's HEALTHCHECK: it probes the
# REST /health endpoint (or the signer port directly when REST is disabled).
# Any other arguments are passed through to bambu-signer (e.g. --debug).
set -u

APP_DIR="${APP_DIR:-/app}"
SIGNER_PORT="${SIGNER_PORT:-4253}"
REST_PORT="${REST_PORT:-8253}"
REST_ENABLED="${REST_ENABLED:-1}"

if [ "${1:-}" = healthcheck ]; then
    if [ "$REST_ENABLED" != "0" ]; then
        exec python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:$REST_PORT/health', timeout=4)"
    fi
    exec python3 -c "import socket; socket.create_connection(('127.0.0.1', $SIGNER_PORT), timeout=4).close()"
fi

pids=()
shutdown() { kill "${pids[@]}" 2>/dev/null; wait; exit 0; }
trap shutdown TERM INT

"$APP_DIR/bambu-signer" --serve-tcp "$SIGNER_PORT" "$@" &
pids+=($!)

if [ "$REST_ENABLED" != "0" ]; then
    python3 "$APP_DIR/rest_server.py" --host 0.0.0.0 --port "$REST_PORT" \
        --signer "127.0.0.1:$SIGNER_PORT" --certs-dir "$APP_DIR/certs" &
    pids+=($!)
fi

wait -n
status=$?
echo "entrypoint: a service process exited (status $status); stopping" >&2
kill "${pids[@]}" 2>/dev/null
wait
exit "$status"

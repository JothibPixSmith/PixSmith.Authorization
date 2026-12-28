#!/usr/bin/env bash
#
# Tears down the debug stack.
#
# By default only the auth server is removed; Postgres and Mailpit are left running, so the
# next F5 is fast, your data survives, and the mail captured so far is still readable —
# Mailpit keeps it inside the container, so stopping it to restart the app would throw away
# the evidence of what the app just sent. Pass --all to stop them too, or --purge to
# additionally delete the volumes.
#
#   ./debug/stop.sh            # remove the server container
#   ./debug/stop.sh --all      # ...and stop Postgres and Mailpit
#   ./debug/stop.sh --purge    # ...and DELETE the database and key volumes

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

if [ -f .env ]; then
    set -a; # shellcheck disable=SC1091
    source .env; set +a
fi

# Must match whatever started the stack: the two engines keep separate containers, images
# and networks, so stopping with the wrong one silently finds nothing.
ENGINE="${CONTAINER_ENGINE:-podman}"

PG_CONTAINER="${PG_CONTAINER:-pixsmith-postgres}"
MAILPIT_CONTAINER="${MAILPIT_CONTAINER:-pixsmith-mailpit}"
SERVER_CONTAINER="${SERVER_CONTAINER:-pixsmith-authserver-debug}"
NETWORK="${DOCKER_NETWORK_NAME:-pixsmith-authorization}"

MODE="${1:-server}"

ok() { printf '  \033[32m✓\033[0m %s\n' "$*"; }

# Existence is checked first because the engines disagree: `podman rm -f` exits 0 for a
# container that was never there, while `docker rm -f` exits 1. Relying on the exit code
# would report "removed" for something that did not exist.
if $ENGINE container exists "$SERVER_CONTAINER" 2>/dev/null \
    || $ENGINE inspect "$SERVER_CONTAINER" >/dev/null 2>&1; then
    $ENGINE rm -f "$SERVER_CONTAINER" >/dev/null 2>&1 && ok "removed $SERVER_CONTAINER"
else
    ok "$SERVER_CONTAINER was not running"
fi

case "$MODE" in
    --all|--purge)
        for c in "$PG_CONTAINER" "$MAILPIT_CONTAINER"; do
            # `stop` does report failure for a missing container on both engines, so the
            # exit code is meaningful here in a way `rm -f`'s is not under podman.
            $ENGINE stop "$c" >/dev/null 2>&1 && ok "stopped $c" || ok "$c was not running"
        done
        ;;
esac

if [ "$MODE" = "--purge" ]; then
    printf '\n\033[1;31mThis deletes the database and the data-protection keys.\033[0m\n'
    printf 'Every user, client, tenant and issued token will be gone. Type "purge" to confirm: '
    read -r confirm
    if [ "$confirm" = "purge" ]; then
        $ENGINE rm -f "$PG_CONTAINER" "$MAILPIT_CONTAINER" >/dev/null 2>&1 || true
        $ENGINE volume rm pixsmith-postgres-data pixsmith-auth-data >/dev/null 2>&1 || true
        $ENGINE network rm "$NETWORK" >/dev/null 2>&1 || true
        ok "volumes and network removed"
    else
        printf '  aborted — nothing was deleted\n'
    fi
fi

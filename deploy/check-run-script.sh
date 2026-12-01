#!/bin/sh
# Checks deploy/peerbus-broker.run without a broker and without s6: it runs
# the script with a stand-in for the peerbus binary and a configuration file
# of plain NAME=value lines, and requires that what the file sets reaches the
# process the script starts. `make deploy-validate` runs it.

set -eu

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# the stand-in prints its arguments and its PEERBUS_ environment
cat > "$work/peerbus" <<'STUB'
#!/bin/sh
echo "args=$*"
env | grep '^PEERBUS_' | sort
STUB
chmod +x "$work/peerbus"

cat > "$work/broker.env" <<'ENV'
# a comment and plain assignments, as the header of the run script shows them
PEERBUS_STATIC_TOKENS=alice:0123456789abcdef0123456789abcdef
PEERBUS_RETENTION=48h
ENV

for shell in sh dash bash; do
    command -v "$shell" >/dev/null 2>&1 || continue
    out=$(PATH="$work:$PATH" PEERBUS_ENV_FILE="$work/broker.env" "$shell" "$here/peerbus-broker.run")
    for want in \
        'args=serve' \
        'PEERBUS_STATIC_TOKENS=alice:0123456789abcdef0123456789abcdef' \
        'PEERBUS_RETENTION=48h' \
        'PEERBUS_LISTEN=0.0.0.0:47821' \
        'PEERBUS_DB=/var/lib/peerbus/peerbus.db'; do
        if ! printf '%s\n' "$out" | grep -qxF "$want"; then
            echo "deploy/peerbus-broker.run under $shell: the broker would not get: $want" >&2
            echo "it got:" >&2
            printf '%s\n' "$out" >&2
            exit 1
        fi
    done
    echo "deploy/peerbus-broker.run under $shell: the configuration file reaches the broker"
done

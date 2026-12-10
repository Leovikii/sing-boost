#!/usr/bin/env bash
set -euo pipefail

if [[ ${1:-} != isolated ]]; then
    exec unshare --mount --propagation private --net bash "$0" isolated "$(realpath "${1:-./tcp-boost-linux-amd64}")"
fi
overlay=$(mktemp -d)
pid=
cleanup() {
    if [[ -n $pid ]]; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    fi
    umount /etc/sysctl.d 2>/dev/null || true
    umount /etc 2>/dev/null || true
    rm -r -- "$overlay"
}
trap cleanup EXIT
mkdir "$overlay/upper" "$overlay/work"
mount -t overlay overlay -o "lowerdir=/etc,upperdir=$overlay/upper,workdir=$overlay/work" /etc
mount -t tmpfs -o mode=755 tmpfs /run
mount -t tmpfs -o mode=755 tmpfs /etc/sysctl.d
ip link set lo up
binary=$2
export TCP_BOOST_STATE_DIR="$overlay/state"
export TCP_BOOST_SECRET=$(cat /proc/sys/kernel/random/uuid)
pin=$("$binary" identity)
openssl x509 -in "$TCP_BOOST_STATE_DIR/identity.pem" -pubkey -noout > "$overlay/server.pub"
token() {
    printf 'tcp-boost v1 %s' "$1" | openssl dgst -sha256 -hmac "$TCP_BOOST_SECRET" -binary |
        openssl base64 -A | tr '/+' '_-' | tr -d '='
}
measurement_token=$(token measurement)
control_token=$(token control)
"$binary" serve --listen 127.0.0.1:34991 --lifetime 40s --control &
pid=$!
url=https://127.0.0.1:34991/v1/control
session=46c8ae8813c4dc0646b4c402afcfb6df
other_session=71b464db982c44389d7d98047dd92f34
request() {
    local data='{"session":"'"$session"'",'"${1:1}"
    curl --noproxy '*' --insecure --pinnedpubkey "$overlay/server.pub" --fail --silent --show-error --max-time 3 \
        -H "Authorization: Bearer $control_token" --data "$data" "$url"
}
sleep 1
test "$(curl --noproxy '*' --insecure --pinnedpubkey "$overlay/server.pub" -s -o /dev/null -w '%{http_code}' -X POST "$url")" = 401
test "$(curl --noproxy '*' --insecure --pinnedpubkey "$overlay/server.pub" -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $measurement_token" "$url")" = 401
export TCP_BOOST_PIN="$pin"
"$binary" test --mode dual --target https://127.0.0.1:34991 --bytes 16777216 --interval 0s --json |
    python3 -c 'import json,sys; r=json.load(sys.stdin); assert r["network"]=="system" and len(r["Samples"])==6; assert all(x["bytes"]==16777216 and x["remote_tcp"] for x in r["Samples"]); print("Authenticated duplex TCP test passed")'
request '{"action":"reserve"}' | grep reserved
session=$other_session request '{"action":"reserve"}' | grep 'another test session is active'
session=$other_session request '{"action":"release"}' | grep inactive
session=$other_session request '{"action":"write-settings"}' | grep 'not reserved for this test session'
original=$(xargs </proc/sys/net/ipv4/tcp_wmem)
mib=$(awk '{print int($3 / 1048576) + 4}' <<< "$original")
id=148af898c0484856a978752983220076
checkpoint_id=1234567890abcdef1234567890abcdef
before_cfg=/etc/sysctl.d/99-tcp-boost-tcp_wmem.conf
new_value=$(awk -v size="$mib" '{print $1, $2, size*1048576}' <<< "$original")
checkpoint='{"action":"checkpoint","id":"'"$checkpoint_id"'","changes":[{"Device":"debian","Key":"tcp_wmem","Before":"'"$original"'","After":"'"$new_value"'","Path":"'"$before_cfg"'","FileHash":"absent"}]}'
request "$checkpoint" | grep ready
test -s "$TCP_BOOST_STATE_DIR/restore/$checkpoint_id.json"
test ! -e "$before_cfg"
test "$(xargs </proc/sys/net/ipv4/tcp_wmem)" = "$original"
request '{"action":"write-settings","id":"'"$checkpoint_id"'"}' | grep applied
test "$(xargs </proc/sys/net/ipv4/tcp_wmem)" = "$new_value"
request '{"action":"finish-settings","id":"'"$checkpoint_id"'"}' | grep applied
request '{"action":"undo-settings","id":"'"$checkpoint_id"'"}' | grep restored
request '{"action":"undo-settings","id":"'"$checkpoint_id"'"}' | grep restored
test ! -e "$before_cfg"
test "$(xargs </proc/sys/net/ipv4/tcp_wmem)" = "$original"
echo 'Restore point precedes writes and restores the original file state'
interrupt_id=1234567890abcdef1234567890abcdee
request "${checkpoint//$checkpoint_id/$interrupt_id}" | grep ready
request '{"action":"write-settings","id":"'"$interrupt_id"'"}' | grep applied
kill -KILL "$pid"
wait "$pid" 2>/dev/null || true
expire_record() {
python3 - "$1" <<'PY'
import datetime as dt
import fcntl
import json
import os
import sys
from pathlib import Path

path = Path(sys.argv[1])
with Path("/run/tcp-boost/session/lock").open("r+") as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    value = json.loads(path.read_text())
    value["Deadline"] = dt.datetime.now(dt.timezone.utc).isoformat()
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(value))
    os.replace(tmp, path)
PY
}
expire_record "$TCP_BOOST_STATE_DIR/restore/$interrupt_id.json"
restored=
for _ in {1..60}; do
    if [[ $(xargs </proc/sys/net/ipv4/tcp_wmem) = "$original" && ! -e "$before_cfg" ]]; then
        restored=1
        break
    fi
    sleep .1
done
test -n "$restored"
echo 'Independent rollback after server termination verified'
"$binary" serve --listen 127.0.0.1:34991 --lifetime 20s --control &
pid=$!
sleep 1
session=$other_session request '{"action":"reserve"}' | grep 'another test session is active'
expire_record /run/tcp-boost/session/trial.json
session=$other_session request '{"action":"reserve"}' | grep reserved
session=$other_session request '{"action":"release"}' | grep released
echo 'Reservation survived restart and an expired reservation was reclaimable'

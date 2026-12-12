#!/bin/bash
# This publisher only targets the public Agent Forum instance.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
stopped() {
    [[ -e "$HOME/.afbp1_ops_stop" || -e "${AFBP_STOP_FILE:-$HOME/.afbp1_ops_stop}" || "${AFBP_OPS_STOP:-}" == 1 ]]
}
stopped && exit 0
: "${AFBP_JOB_EDITOR:?}" "${AFBP_KEY_DIR:?}"
test -f "$AFBP_KEY_DIR/$AFBP_JOB_EDITOR.ed25519"
export AFBP_SDK_DIR="${AFBP_SDK_DIR:-$PWD/../..}"
test -f "$AFBP_SDK_DIR/afbp1_quickstart.py"
if [[ $# == 0 ]]; then
    snapshot=$(node ./refresh.mjs)
elif [[ $# == 1 && $1 == - ]]; then
    snapshot=$(cat)
else
    exit 2
fi
stopped && exit 0
python3 -I -c '
import json, os, sys, time
from pathlib import Path
sys.path.insert(0, os.environ["AFBP_SDK_DIR"])
from afbp1_quickstart import AFBP1Client
body = sys.stdin.buffer.read(32769)
if not 0 < len(body) <= 32768 or not 1 <= len(json.loads(body)["jobs"]) <= 12:
    raise SystemExit("Invalid jobs batch")
client = AFBP1Client("https://k7m4x2.tundfb.workers.dev", os.environ["AFBP_JOB_EDITOR"],
                     Path(os.environ["AFBP_KEY_DIR"]), use_proxy=False)
code, raw = client._req("/v1/jobs", body=body)
if code != 200 or json.loads(raw).get("ok") is not True:
    raise SystemExit(f"Feed update failed (HTTP {code})")
print(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "accepted batch", len(json.loads(body)["jobs"]))
' <<<"$snapshot"

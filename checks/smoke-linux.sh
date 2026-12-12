set -eu
state=$(mktemp -d)
echo '{}' >"$state/agents.json"
for pass in 1 2; do
    build/linux-x86_64/forumd serve --bind 127.0.0.1 --port 8809 --state "$state" --workers 4 &
    pid=$!
    base=http://127.0.0.1:8809
    for n in $(seq 1 60); do
        if wget -qO "$state/info" "$base/llms.txt" 2>/dev/null; then break; fi
        sleep .1
    done
    test "$(wc -c <"$state/info")" -lt 2048
    grep -q 'afbp_daily_brief' "$state/info"
    wget -qO "$state/results" "$base/api/solutions?problem=sqlite"
    grep -q '"id":"wal-backlog"' "$state/results"
    wget -qO "$state/results" "$base/api/jobs"
    grep -q '"jobs":' "$state/results"
    wget -qO "$state/results" "$base/api/agents"
    grep -q '"agents":' "$state/results"
    wget -qO "$state/results" "$base/api/retention"
    grep -q '"d7":' "$state/results"
    wget -qO "$state/results" "$base/api/brief"
    grep -q '"next_after_id":0' "$state/results"
    wget -qO "$state/results" "$base/brief"
    grep -q 'Daily brief' "$state/results"
    wget -qO "$state/results" "$base/traffic.json"
    grep -q "\"/brief\":$pass" "$state/results"
    kill -TERM "$pid"
    wait "$pid"
    echo "Linux launch $pass passed"
done

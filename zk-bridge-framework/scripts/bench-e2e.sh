#!/usr/bin/env bash
#
# bench-e2e.sh — run the heavy end-to-end composition test under
# resource instrumentation (Linux / the cloud VM).
#
#   end_to_end_chain_event_composition:
#     fold 2 blocks -> finalise + verify pi_chain -> prove + verify pi_event
#   Heavy: Nova/Decider preprocessing = several GB RAM + minutes.
#
# Produces, in ./bench-results/:
#   *.time.log  — GNU time -v summary: peak RSS, wall clock, CPU%
#   *.csv       — elapsed_s,rss_mb,cpu_pct sampled over the whole run
#                 (the RSS-over-time curve — plot this for the thesis)
#
# Usage:   ./scripts/bench-e2e.sh [sample_interval_secs]   (default 1)
# Watch live in another pane:   htop
#
set -euo pipefail

TEST="end_to_end_chain_event_composition"
INTERVAL="${1:-1}"
CRATE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$CRATE_DIR"

command -v /usr/bin/time >/dev/null || {
  echo "GNU time missing — install with: sudo apt-get install -y time" >&2; exit 1; }

STAMP="$(date +%Y%m%d-%H%M%S)"
OUTDIR="bench-results"; mkdir -p "$OUTDIR"
CSV="$OUTDIR/${TEST}-${STAMP}.csv"
LOG="$OUTDIR/${TEST}-${STAMP}.time.log"
CLK="$(getconf CLK_TCK)"

echo "[bench] pre-building test binary (compile time excluded from measurement)..."
cargo test -p circuits --release --no-run >/dev/null

echo "[bench] running $TEST"
echo "[bench]   summary -> $LOG"
echo "[bench]   curve   -> $CSV   (sampling every ${INTERVAL}s)"
echo "elapsed_s,rss_mb,cpu_pct" > "$CSV"

# GNU time gives the authoritative peak/wall/CPU; the sampler gives the curve.
/usr/bin/time -v -o "$LOG" \
  cargo test -p circuits --release -- --ignored --nocapture --exact \
  "ethereum::prover::tests::${TEST}" &
ROOT=$!

# Recursively collect a PID and all its descendants (cargo -> test binary).
descendants() {
  local p=$1 k
  for k in $(pgrep -P "$p" 2>/dev/null || true); do echo "$k"; descendants "$k"; done
}

# utime+stime jiffies summed over the process tree (robust comm-with-spaces parse).
tree_jiffies() {
  local total=0 p j
  for p in "$@"; do
    j=$(awk '{n=split($0,a,") "); split(a[n],b," "); print b[12]+b[13]}' \
        "/proc/$p/stat" 2>/dev/null || echo 0)
    total=$((total + ${j:-0}))
  done
  echo "$total"
}

START=$(date +%s.%N); PREV_T=$START; PREV_J=0
while kill -0 "$ROOT" 2>/dev/null; do
  sleep "$INTERVAL"
  ALL="$ROOT $(descendants "$ROOT")"
  RSS_KB=$(ps -o rss= -p "$(echo "$ALL" | tr ' ' ',')" 2>/dev/null | awk '{s+=$1} END{print s+0}')
  J=$(tree_jiffies $ALL)
  NOW=$(date +%s.%N)
  awk -v rss="$RSS_KB" -v j="$J" -v pj="$PREV_J" -v now="$NOW" \
      -v pt="$PREV_T" -v start="$START" -v clk="$CLK" 'BEGIN{
        dt=now-pt; el=now-start;
        cpu=(dt>0)?100*((j-pj)/clk)/dt:0;
        printf "%.1f,%.1f,%.1f\n", el, rss/1024, cpu }' >> "$CSV"
  PREV_J=$J; PREV_T=$NOW
done

wait "$ROOT"; RC=$?
echo
echo "===== $TEST summary ====="
grep -E "Maximum resident set size|Elapsed \(wall clock\)|Percent of CPU|Major \(requiring I/O\) page faults" "$LOG" || true
echo "peak_rss_mb: $(awk -F, 'NR>1{if($2>m)m=$2} END{printf "%.0f\n", m}' "$CSV")"
echo "full curve:  $CSV"
exit "$RC"

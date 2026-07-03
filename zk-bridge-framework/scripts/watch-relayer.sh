#!/usr/bin/env bash
#
# watch-relayer.sh — external, zero-touch resource monitor for the LIVE relayer.
#
# Reads /proc/<pid>/{status,stat} from a SEPARATE process every INTERVAL secs.
# It never allocates inside the relayer and never adds a tracing span on the
# fold hot-path, so it CANNOT reproduce the per-step-logging OOM — it only
# observes. Run it on the VM (Linux) right after you start the relayer.
#
# Output (in ./logs/):
#   relayer-watch-<stamp>.csv  — elapsed_s,iso_ts,rss_mb,peak_rss_mb,cpu_pct
#     * rss_mb       : current resident set (VmRSS)
#     * peak_rss_mb  : kernel's monotonic peak (VmHWM) — authoritative, exact
#                      even at coarse sampling; this is your headline peak RSS.
#     * cpu_pct      : %CPU since last sample (>100 across cores)
#
# Usage:  ./scripts/watch-relayer.sh [pid_or_pattern] [interval_secs]
#   pattern default: release/relayer     interval default: 5
# Plot the CSV (rss_mb vs elapsed_s) for the thesis memory-curve figure.
set -euo pipefail

PAT="${1:-release/relayer}"
INT="${2:-5}"
cd "$(dirname "${BASH_SOURCE[0]}")/.."
mkdir -p logs

if [[ "$PAT" =~ ^[0-9]+$ ]]; then
  PID="$PAT"
else
  PID="$(pgrep -f "$PAT" | head -n1 || true)"
fi
[[ -n "${PID:-}" && -d "/proc/$PID" ]] || {
  echo "watch-relayer: no process for '$PAT' — start the relayer first, or pass a PID." >&2
  exit 1; }

STAMP="$(date +%Y%m%d-%H%M%S)"
CSV="logs/relayer-watch-${STAMP}.csv"
CLK="$(getconf CLK_TCK)"
echo "elapsed_s,iso_ts,rss_mb,peak_rss_mb,cpu_pct" > "$CSV"
echo "[watch] pid=$PID interval=${INT}s -> $CSV"

field() { awk -v k="$1" '$1==k{print $2; exit}' "/proc/$PID/status"; }  # value in KB

START=$(date +%s.%N); PREV_T=$START; PREV_J=0
while [[ -d "/proc/$PID" ]]; do
  RSS=$(field VmRSS:); HWM=$(field VmHWM:)
  # utime(14)+stime(15); split on ") " so a comm with spaces/parens is safe.
  J=$(awk '{n=split($0,a,") "); split(a[n],b," "); print b[12]+b[13]}' \
      "/proc/$PID/stat" 2>/dev/null || echo 0)
  NOW=$(date +%s.%N); TS=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  awk -v rss="${RSS:-0}" -v hwm="${HWM:-0}" -v j="${J:-0}" -v pj="$PREV_J" \
      -v now="$NOW" -v pt="$PREV_T" -v st="$START" -v clk="$CLK" -v ts="$TS" 'BEGIN{
        dt=now-pt; el=now-st; cpu=(dt>0)?100*((j-pj)/clk)/dt:0;
        printf "%.1f,%s,%.1f,%.1f,%.1f\n", el, ts, rss/1024, hwm/1024, cpu }' \
    | tee -a "$CSV"
  PREV_J=$J; PREV_T=$NOW
  sleep "$INT"
done

echo "[watch] pid $PID exited."
echo "[watch] PEAK RSS: $(awk -F, 'NR>1{if($4>m)m=$4} END{printf "%.0f MB\n", m}' "$CSV")"
echo "[watch] curve:    $CSV"

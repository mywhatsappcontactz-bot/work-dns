#!/usr/bin/env bash
# Measures the gateway's answer time after idle periods, to tell a stale upstream connection from a gateway stall.
# Starts only the gateway service. No agent, no DNS changes. A systemd timer stops the gateway after 1500 s.
set -u
cd / || exit 1
GWU=work-dns-gateway
STATE=/var/lib/work-dns-gw
TIMER=work-dns-test-timeout

cleanup() {
  trap - EXIT INT TERM
  sudo systemctl stop "$GWU" >/dev/null 2>&1
  sudo systemctl stop "$TIMER.timer" >/dev/null 2>&1
  sudo systemctl reset-failed "$GWU" >/dev/null 2>&1
  rm -f /tmp/qi.bin /tmp/qi.out
}
trap cleanup EXIT INT TERM

[ -f /etc/systemd/system/work-dns-gateway.service ] || { echo "the gateway unit is not installed"; exit 1; }
sudo -v || exit 1
if systemctl is-active --quiet "$GWU"; then echo "the gateway service is already running: stop it first"; exit 1; fi
if ss -ltn | grep -q ':8053 '; then echo "port 8053 is busy"; exit 1; fi
sudo sh -c "rm -f $STATE/audit.db $STATE/audit.db-wal $STATE/audit.db-shm"
sudo systemd-run --quiet --on-active=1500 --unit="$TIMER" systemctl stop "$GWU" || { echo "could not set the safety timer"; exit 1; }

SINCE=$(date '+%Y-%m-%d %H:%M:%S')
sudo systemctl start "$GWU"
up=0
for i in $(seq 1 50); do
  if curl -s -o /dev/null http://127.0.0.1:8053/health; then up=1; break; fi
  sleep 0.2
done
if [ "$up" != 1 ]; then
  echo "the gateway service did not come up:"
  journalctl -u "$GWU" --since "$SINCE" --no-pager -o cat | tail -n 15
  exit 1
fi
T=$(cat "$HOME/gw-demo/demo-token")

# one query: prints "<kind>: <seconds> http=<code> rcode=<n>"
probe() {
  local kind=$1 wire r out b rc
  if [ "$kind" = blocked ]; then
    wire='\x08facebook\x03com'
  else
    r=$(date +%s%N | cut -c1-12)
    wire="\x0c${r}\x06google\x03com"
  fi
  printf "\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00${wire}\x00\x00\x01\x00\x01" > /tmp/qi.bin
  out=$(curl -s -m 10 -o /tmp/qi.out -w "%{time_total}s http=%{http_code}" -X POST -H "Content-Type: application/dns-message" -H "Authorization: Bearer $T" --data-binary @/tmp/qi.bin http://127.0.0.1:8053/dns-query)
  b=$(od -An -tx1 -j3 -N1 /tmp/qi.out 2>/dev/null | tr -d ' \n')
  if [ -n "$b" ]; then rc=$((0x$b & 15)); else rc="n/a"; fi
  echo "    $kind: ${out} rcode=$rc"
}

echo "gateway up (upstream 1.0.0.1, then 9.9.9.9). No agent, no DNS changes."
echo "--- baseline: three uncached allowed queries back to back (the first opens a fresh upstream connection)"
probe allowed; probe allowed; probe allowed

for idle in 30 90 180 300; do
  echo "--- after $idle s idle: a blocked query (never leaves the gateway), then two uncached allowed queries"
  sleep "$idle"
  probe blocked
  probe allowed
  probe allowed
done

echo "--- gateway journal: upstream problems"
journalctl -u "$GWU" --since "$SINCE" --no-pager -o short-precise | grep -E 'upstream failed' | cut -c1-200 | head -n 12
echo "--- stopping the gateway service"
sudo systemctl stop "$GWU"
echo "result: $(systemctl show -p Result --value "$GWU")"

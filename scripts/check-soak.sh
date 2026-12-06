#!/usr/bin/env bash
# 15 minute soak with both services running and DNS enforced. Every 75 s it times one uncached lookup of a
# random name under google.com through the whole path (system resolver, agent stub, gateway, upstream).
# A systemd timer stops both services after 1500 s even if this script dies. sudo is kept alive while it runs.
set -u
cd / || exit 1
GWU=work-dns-gateway
AGU=work-dns-agent
STATE=/var/lib/work-dns-gw
TIMER=work-dns-test-timeout
KEEP=""

cleanup() {
  trap - EXIT INT TERM
  sudo systemctl stop "$AGU" >/dev/null 2>&1
  sudo systemctl stop "$GWU" >/dev/null 2>&1
  sudo systemctl stop "$TIMER.timer" >/dev/null 2>&1
  sudo systemctl reset-failed "$AGU" "$GWU" >/dev/null 2>&1
  if [ -n "$KEEP" ]; then kill "$KEEP" 2>/dev/null; fi
}
trap cleanup EXIT INT TERM

getent passwd work-dns-gw >/dev/null || { echo "the work-dns-gw account is missing"; exit 1; }
for f in /etc/systemd/system/work-dns-gateway.service /etc/systemd/system/work-dns-agent.service; do
  [ -f "$f" ] || { echo "missing unit: $f"; exit 1; }
done
grep -q 'DEFAULT_GATEWAY_TIMEOUT_MS' /opt/work-dns/apps/agent/dist/dns-stub.js || { echo "the deployed agent lacks the 6 s patience change: run scripts/deploy-local.sh"; exit 1; }
sudo -v || exit 1
( while true; do sudo -n true 2>/dev/null; sleep 50; done ) &
KEEP=$!
for u in "$AGU" "$GWU"; do
  if systemctl is-active --quiet "$u"; then echo "$u is already running: stop it first"; exit 1; fi
done
if ss -ltn | grep -q ':8053 '; then echo "port 8053 is busy"; exit 1; fi
if ss -lun | grep -q ':53 '; then echo "udp port 53 is busy"; exit 1; fi
echo "deployed build: $(cat /opt/work-dns/DEPLOYED_COMMIT)"
echo "network resolvers before enforcement:"; grep -E '^nameserver' /etc/resolv.conf
sudo sh -c "rm -f $STATE/audit.db $STATE/audit.db-wal $STATE/audit.db-shm"
sudo systemd-run --quiet --on-active=1500 --unit="$TIMER" systemctl stop "$AGU" "$GWU" || { echo "could not set the safety timer"; exit 1; }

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

ASINCE=$(date '+%Y-%m-%d %H:%M:%S')
sudo systemctl start "$AGU"
ok=0
for i in $(seq 1 100); do
  if journalctl -u "$AGU" --since "$ASINCE" --no-pager -o cat 2>/dev/null | grep -q 'agent running'; then ok=1; break; fi
  if ! systemctl is-active --quiet "$AGU"; then break; fi
  sleep 0.3
done
if [ "$ok" != 1 ]; then
  echo "the agent service did not reach 'agent running':"
  journalctl -u "$AGU" --since "$ASINCE" --no-pager -o cat | tail -n 15
  exit 1
fi
echo "both services running; DNS is enforced. 12 probes, one every 75 s (about 15 minutes)."
echo "(getent exit 2 is expected: a random name under google.com does not exist; the time is what matters)"

probe() {
  local r t0 t1 rc
  r=$(date +%s%N | cut -c1-12)
  t0=$(date +%s.%N)
  getent ahosts "r${r}.google.com" >/dev/null 2>&1; rc=$?
  t1=$(date +%s.%N)
  printf '  %s  %ss  getent exit %s\n' "$(date +%H:%M:%S)" "$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.2f", b-a}')" "$rc"
}
for i in $(seq 1 12); do
  sleep 75
  probe
done

echo "--- results"
echo "agent restarts during the soak: $(systemctl show -p NRestarts --value "$AGU")"
echo "'gateway unreachable' lines in the agent journal: $(journalctl -u "$AGU" --since "$ASINCE" --no-pager -o cat | grep -c 'gateway unreachable')"
sudo systemctl stop "$AGU"
echo "agent result: $(systemctl show -p Result --value "$AGU")"
grep -E '^nameserver' /etc/resolv.conf
sudo systemctl stop "$GWU"
echo "gateway result: $(systemctl show -p Result --value "$GWU")"
echo "--- agent outbox bytes (0 means every event was confirmed)"
sudo wc -c /var/lib/work-dns/agent-outbox.jsonl
echo "--- audit log"
sudo -u work-dns-gw node --input-type=module -e "const { SqliteEventStore } = await import('/opt/work-dns/packages/events/dist/index.js'); const s = new SqliteEventStore('$STATE/audit.db'); const counts = {}; for (const e of s.readAll('comp-demo')) { const k = e.type + ' (' + (e.payload.source ?? 'witnessed') + ')'; counts[k] = (counts[k] ?? 0) + 1; if (e.type.startsWith('fail_open')) console.log(e.occurredAt.slice(11, 19), e.type, e.payload.cause ?? e.payload.reason ?? '', e.payload.durationSeconds !== undefined ? 'duration=' + e.payload.durationSeconds + 's' : ''); } console.log(counts); console.log(s.verify('comp-demo')); s.close();"

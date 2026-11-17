#!/usr/bin/env bash
# Runs the gateway and agent systemd services together, stops them cleanly and reads the audit log.
# DNS is enforced while it runs. A systemd timer stops both services after 180 s even if this script dies.
set -u
cd / || exit 1
GWU=work-dns-gateway
AGU=work-dns-agent
STATE=/var/lib/work-dns-gw
TIMER=work-dns-test-timeout

cleanup() {
  trap - EXIT INT TERM
  sudo systemctl stop "$AGU" >/dev/null 2>&1
  sudo systemctl stop "$GWU" >/dev/null 2>&1
  sudo systemctl stop "$TIMER.timer" >/dev/null 2>&1
  sudo systemctl reset-failed "$AGU" "$GWU" >/dev/null 2>&1
}
trap cleanup EXIT INT TERM

getent passwd work-dns-gw >/dev/null || { echo "the work-dns-gw account is missing"; exit 1; }
for f in /etc/systemd/system/work-dns-gateway.service /etc/systemd/system/work-dns-agent.service; do
  [ -f "$f" ] || { echo "missing unit: $f"; exit 1; }
done
sudo -v || exit 1
for u in "$AGU" "$GWU"; do
  if systemctl is-active --quiet "$u"; then echo "$u is already running: stop it first"; exit 1; fi
done
if ss -ltn | grep -q ':8053 '; then echo "port 8053 is busy"; exit 1; fi
if ss -lun | grep -q ':53 '; then echo "udp port 53 is busy"; exit 1; fi
echo "deployed build: $(cat /opt/work-dns/DEPLOYED_COMMIT)"
sudo rm -f "$STATE/audit.db" "$STATE/audit.db-wal" "$STATE/audit.db-shm"

sudo systemd-run --quiet --on-active=180 --unit="$TIMER" systemctl stop "$AGU" "$GWU" || { echo "could not set the safety timer"; exit 1; }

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
for i in $(seq 1 75); do
  if journalctl -u "$AGU" --since "$ASINCE" --no-pager -o cat 2>/dev/null | grep -q 'agent running'; then ok=1; break; fi
  if ! systemctl is-active --quiet "$AGU"; then break; fi
  sleep 0.2
done
if [ "$ok" != 1 ]; then
  echo "the agent service did not reach 'agent running':"
  journalctl -u "$AGU" --since "$ASINCE" --no-pager -o cat | tail -n 15
  exit 1
fi
echo "both services running; DNS is enforced"
echo "agent runs as: $(ps -o user:20= -p "$(systemctl show -p MainPID --value "$AGU")" | tr -d ' ')"
echo "gateway runs as: $(ps -o user:20= -p "$(systemctl show -p MainPID --value "$GWU")" | tr -d ' ')"

for i in 1 2 3; do
  getent ahosts facebook.com > /dev/null
  getent ahosts twitter.com > /dev/null
  sleep 1
done
if getent ahosts mail.google.com > /dev/null; then echo "allowed lookup worked"; else echo "allowed lookup FAILED"; fi
sleep 8

echo "--- clean stop of the agent service"
sudo systemctl stop "$AGU"
echo "agent result: $(systemctl show -p Result --value "$AGU")"
echo "resolv.conf now:"
grep -E '^nameserver' /etc/resolv.conf
echo "--- clean stop of the gateway service"
sudo systemctl stop "$GWU"
echo "gateway result: $(systemctl show -p Result --value "$GWU")"

echo "--- agent journal"
journalctl -u "$AGU" --since "$ASINCE" --no-pager -o cat | grep -E 'agent started|agent running|shutdown requested|DNS restored|agent stopped|login session|unexpected user name'
echo "--- gateway journal"
journalctl -u "$GWU" --since "$SINCE" --no-pager -o cat | grep -E 'gateway started|shutdown requested|gateway stopped'
echo "--- agent outbox (0 bytes means every event was confirmed):"
sudo wc -c /var/lib/work-dns/agent-outbox.jsonl
echo "--- audit log, read as the gateway account"
sudo -u work-dns-gw node --input-type=module -e "const { SqliteEventStore } = await import('/opt/work-dns/packages/events/dist/index.js'); const s = new SqliteEventStore('$STATE/audit.db'); const sums = {}; for (const e of s.readAll('comp-demo')) { const p = e.payload; if (e.type !== 'dns_blocked') { console.log(e.sequenceNumber, e.type, p.source ?? 'witnessed'); continue; } const key = (p.loggedOsUser ?? '?') + ' / ' + (p.loggedOsUserSource ?? 'no marker'); sums[key] = (sums[key] ?? 0) + (p.count ?? 1); if (p.domain === 'facebook.com' || p.domain === 'twitter.com') console.log(e.sequenceNumber, p.domain, p.rollup ? 'ROLLUP' : 'FIRST', 'user=' + p.loggedOsUser, 'count=' + p.count); } console.log('attempts by user / marker:', sums); console.log(s.verify('comp-demo')); s.close();"
echo "--- state dir (every file should belong to work-dns-gw):"
sudo ls -la "$STATE"

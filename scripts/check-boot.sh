#!/usr/bin/env bash
# Read-only report on what happened at boot, for a reboot with both services enabled.
set -u
cd / || exit 1
GWU=work-dns-gateway
AGU=work-dns-agent
STATE=/var/lib/work-dns-gw

echo "boot time: $(uptime -s)   now: $(date '+%Y-%m-%d %H:%M:%S')"
for u in "$GWU" "$AGU"; do
  echo "$u: enabled=$(systemctl is-enabled "$u" 2>&1) active=$(systemctl is-active "$u")"
  systemctl show "$u" -p NRestarts -p Result | tr '\n' ' '
  echo
done
echo "--- agent journal this boot (seconds since boot)"
journalctl -b -u "$AGU" --no-pager -o short-monotonic | grep -E 'Started|Scheduled restart|refusing to enforce|no connected|agent started|agent running|Failed with|Main process exited' | cut -c1-150 | head -n 24
echo "--- gateway journal this boot"
journalctl -b -u "$GWU" --no-pager -o short-monotonic | grep -E 'Started|gateway started|error|Failed' | cut -c1-150 | head -n 8
echo "--- resolv.conf (127.0.0.1 only means enforced)"
grep -E '^nameserver' /etc/resolv.conf
echo "--- lookups (blocked should be exit 2, allowed exit 0)"
getent ahosts facebook.com > /dev/null; echo "facebook.com: exit $?"
getent ahosts mail.google.com > /dev/null; echo "mail.google.com: exit $?"
echo "--- safety timer"
systemctl list-timers work-dns-test-stop.timer --no-pager 2>&1 | head -n 3
echo "--- clock sync while DNS is enforced"
timedatectl show -p NTP -p NTPSynchronized 2>&1
echo "--- agent outbox bytes (0 means every event was confirmed)"
sudo wc -c /var/lib/work-dns/agent-outbox.jsonl
echo "--- audit log: events by type"
sudo -u work-dns-gw node --input-type=module -e "const { SqliteEventStore } = await import('/opt/work-dns/packages/events/dist/index.js'); const s = new SqliteEventStore('$STATE/audit.db'); const counts = {}; for (const e of s.readAll('comp-demo')) { const k = e.type + ' (' + (e.payload.source ?? 'witnessed') + ')'; counts[k] = (counts[k] ?? 0) + 1; } console.log(counts); console.log(s.verify('comp-demo')); s.close();"

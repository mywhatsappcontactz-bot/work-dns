#!/usr/bin/env bash
# Starts the gateway systemd service alone (no agent, no DNS changes) and checks how it is locked down.
set -u
cd / || exit 1
GWU=work-dns-gateway
STATE=/var/lib/work-dns-gw
CFG=/etc/work-dns-gw

cleanup() {
  trap - EXIT INT TERM
  sudo systemctl stop "$GWU" >/dev/null 2>&1
  sudo systemctl reset-failed "$GWU" >/dev/null 2>&1
  rm -f /tmp/qg.bin /tmp/qg.out
}
trap cleanup EXIT INT TERM

getent passwd work-dns-gw >/dev/null || { echo "the work-dns-gw account is missing"; exit 1; }
[ -f /etc/systemd/system/work-dns-gateway.service ] || { echo "the gateway unit is not installed"; exit 1; }
sudo -v || exit 1
if systemctl is-active --quiet "$GWU"; then echo "the gateway service is already running: stop it first"; exit 1; fi
if ss -ltn | grep -q ':8053 '; then echo "port 8053 is busy"; exit 1; fi
echo "deployed build: $(cat /opt/work-dns/DEPLOYED_COMMIT)"
sudo rm -f "$STATE/audit.db" "$STATE/audit.db-wal" "$STATE/audit.db-shm"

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

GPID=$(systemctl show -p MainPID --value "$GWU")
echo "gateway is up"
echo "runs as: $(ps -o user:20= -p "$GPID" | tr -d ' ')"
echo "listening on: $(ss -ltn | grep ':8053 ' | awk '{print $4}' | tr '\n' ' ')"
sudo grep -E 'NoNewPrivs|CapEff' /proc/$GPID/status
sudo stat -c 'state dir: %U:%G mode %a' "$STATE"
sudo stat -c 'audit db: %U:%G mode %a' "$STATE/audit.db"
sudo stat -c 'config: %U:%G mode %a %n' "$CFG/tokens.json" "$CFG/policies.json"
echo "mount options of $CFG inside the service: $(sudo grep " $CFG " /proc/$GPID/mountinfo | awk '{print $6}' | head -n 1)"
if out=$(sudo nsenter -t "$GPID" -m -S "$(id -u work-dns-gw)" -G "$(id -g work-dns-gw)" chmod 400 "$CFG/tokens.json" 2>&1); then
  echo "inside the service, as the gateway account: chmod WORKED (the config is NOT protected)"
else
  echo "inside the service, as the gateway account: chmod blocked ($out)"
fi
if sudo -u work-dns-gw chmod 400 "$CFG/tokens.json" 2>/dev/null; then
  echo "outside the service, same account: chmod works (so the read-only mount is what protects it)"
else
  echo "outside the service, same account: chmod also fails (permissions alone protect it)"
fi

T=$(cat "$HOME/gw-demo/demo-token")
q() {
  printf "\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00$1\x00\x00\x01\x00\x01" > /tmp/qg.bin
  local code b rc
  code=$(curl -s -o /tmp/qg.out -w "%{http_code}" -X POST -H "Content-Type: application/dns-message" -H "Authorization: Bearer $T" --data-binary @/tmp/qg.bin http://127.0.0.1:8053/dns-query)
  b=$(od -An -tx1 -j3 -N1 /tmp/qg.out 2>/dev/null | tr -d ' \n')
  if [ -n "$b" ]; then rc=$((0x$b & 15)); else rc="n/a"; fi
  echo "HTTP $code, DNS rcode $rc"
}
echo "allowed lookup (mail.google.com): $(q '\x04mail\x06google\x03com')"
echo "blocked lookup (facebook.com): $(q '\x08facebook\x03com')"
echo "request without a token: HTTP $(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/dns-message' --data-binary @/tmp/qg.bin http://127.0.0.1:8053/dns-query)"

sleep 6
echo "--- stopping the gateway service"
sudo systemctl stop "$GWU"
echo "result: $(systemctl show -p Result --value "$GWU")"
journalctl -u "$GWU" --since "$SINCE" --no-pager -o cat | grep -E 'gateway started|shutdown requested|gateway stopped|error|failed' | head -n 8
echo "--- audit log, read as the gateway account"
sudo -u work-dns-gw node --input-type=module -e "const { SqliteEventStore } = await import('/opt/work-dns/packages/events/dist/index.js'); const s = new SqliteEventStore('$STATE/audit.db'); for (const e of s.readAll('comp-demo')) console.log(e.sequenceNumber, e.type, e.payload.domain ?? '', 'user=' + (e.payload.loggedOsUser ?? '-')); console.log(s.verify('comp-demo')); s.close();"
echo "--- state dir (every file should belong to work-dns-gw):"
sudo ls -la "$STATE"

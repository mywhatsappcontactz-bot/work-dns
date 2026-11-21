#!/usr/bin/env bash
# Checks the agent service's restart behavior: boot order, crash recovery, and retries while the gateway is unreachable.
# DNS is enforced during parts of this run. A systemd timer stops both services and removes the test drop-in after 400 s.
set -u
cd / || exit 1
GWU=work-dns-gateway
AGU=work-dns-agent
STATE=/var/lib/work-dns-gw
TIMER=work-dns-test-timeout
DROPIN_DIR=/run/systemd/system/$AGU.service.d
DROPIN=$DROPIN_DIR/test-dead-gateway.conf

cleanup() {
  trap - EXIT INT TERM
  sudo systemctl stop "$AGU" >/dev/null 2>&1
  sudo systemctl stop "$GWU" >/dev/null 2>&1
  sudo rm -f "$DROPIN"
  sudo rmdir "$DROPIN_DIR" >/dev/null 2>&1
  sudo systemctl daemon-reload >/dev/null 2>&1
  sudo systemctl stop "$TIMER.timer" >/dev/null 2>&1
  sudo systemctl reset-failed "$AGU" "$GWU" >/dev/null 2>&1
}
trap cleanup EXIT INT TERM

now() { date +%s.%N; }
since() { awk -v a="$1" -v b="$(now)" 'BEGIN{printf "%.1f", b-a}'; }
nrestarts() { systemctl show -p NRestarts --value "$AGU"; }
mainpid() { systemctl show -p MainPID --value "$AGU"; }
enforced() {
  local n
  n=$(grep -E '^nameserver' /etc/resolv.conf | awk '{print $2}' | sort -u | tr '\n' ' ')
  [ "$n" = "127.0.0.1 " ]
}
wait_enforced() {
  local end=$(( $(date +%s) + $1 )) p
  while [ "$(date +%s)" -lt "$end" ]; do
    if enforced; then
      p=$(mainpid)
      if [ "$p" != "0" ] && [ "$p" != "${2:-x}" ]; then return 0; fi
    fi
    sleep 0.2
  done
  return 1
}
measure_outage() {
  local t0 tleak="" end p
  t0=$(now); end=$(( $(date +%s) + $2 ))
  while [ "$(date +%s)" -lt "$end" ]; do
    if enforced; then
      p=$(mainpid)
      if [ -n "$tleak" ] && [ "$p" != "0" ] && [ "$p" != "$1" ]; then
        echo "DNS was unenforced for $(awk -v a="$tleak" -v b="$(now)" 'BEGIN{printf "%.1f", b-a}') s; the agent was back after $(since "$t0") s"
        return 0
      fi
    else
      if [ -z "$tleak" ]; then tleak=$(now); fi
    fi
    sleep 0.2
  done
  echo "the agent did not come back enforced within $2 s"
  return 1
}

getent passwd work-dns-gw >/dev/null || { echo "the work-dns-gw account is missing"; exit 1; }
sudo -v || exit 1
[ "$(systemctl show -p Restart --value "$AGU")" = "on-failure" ] || { echo "the installed agent unit does not have Restart=on-failure"; exit 1; }
for u in "$AGU" "$GWU"; do
  if systemctl is-active --quiet "$u"; then echo "$u is already running: stop it first"; exit 1; fi
done
if ss -ltn | grep -q ':8053 '; then echo "port 8053 is busy"; exit 1; fi
if ss -lun | grep -q ':53 '; then echo "udp port 53 is busy"; exit 1; fi
if [ -e "$DROPIN" ]; then echo "removing a leftover test drop-in"; sudo rm -f "$DROPIN"; sudo systemctl daemon-reload; fi
echo "deployed build: $(cat /opt/work-dns/DEPLOYED_COMMIT)"
sudo rm -f "$STATE/audit.db" "$STATE/audit.db-wal" "$STATE/audit.db-shm"
sudo systemd-run --quiet --on-active=400 --unit="$TIMER" /bin/sh -c "systemctl stop $AGU $GWU; rm -f $DROPIN; systemctl daemon-reload" || { echo "could not set the safety timer"; exit 1; }
SINCE=$(date '+%Y-%m-%d %H:%M:%S')

echo "--- 1. boot order: start only the agent unit (it should pull the gateway in)"
t=$(now)
sudo systemctl start "$AGU"
if wait_enforced 60; then
  echo "enforced $(since "$t") s after the start"
else
  echo "NOT enforced within 60 s; agent journal:"
  journalctl -u "$AGU" --since "$SINCE" --no-pager -o cat | tail -n 12
  exit 1
fi
echo "gateway: $(systemctl is-active "$GWU"), agent restarts so far: $(nrestarts)"
echo "failed first attempts: $(journalctl -u "$AGU" --since "$SINCE" --no-pager -o cat | grep -c 'refusing to enforce')"

echo "--- 2. crash: SIGKILL on the agent"
OLD=$(mainpid)
sudo kill -9 "$OLD"
measure_outage "$OLD" 90 || exit 1
echo "agent restarts so far: $(nrestarts)"
getent ahosts facebook.com > /dev/null; echo "blocked lookup after recovery (facebook.com): exit $? (2 means blocked)"
if getent ahosts mail.google.com > /dev/null; then echo "allowed lookup after recovery: works"; else echo "allowed lookup after recovery: FAILED"; fi
echo "--- 2b. a second crash after the agent has been healthy for 20 s (does the backoff reset?)"
sleep 20
OLD2=$(mainpid)
sudo kill -9 "$OLD2"
measure_outage "$OLD2" 90 || exit 1
echo "agent restarts so far: $(nrestarts)"

echo "--- 3. the agent cannot reach the gateway (pointed at a closed port by a temporary drop-in)"
sudo mkdir -p "$DROPIN_DIR"
printf '[Service]\nEnvironment=AGENT_GATEWAY_URL=http://127.0.0.1:9/dns-query\n' | sudo tee "$DROPIN" > /dev/null
sudo systemctl daemon-reload
S3=$(date '+%Y-%m-%d %H:%M:%S')
sudo systemctl restart "$AGU"
T3=$(now); last=""
for i in $(seq 1 28); do
  cur="restarts=$(nrestarts) enforced=$(enforced && echo yes || echo no)"
  if [ "$cur" != "$last" ]; then echo "  +$(since "$T3") s: $cur"; last="$cur"; fi
  sleep 1
done
echo "agent state now: $(systemctl is-active "$AGU"); failed starts since step 3: $(journalctl -u "$AGU" --since "$S3" --no-pager -o cat | grep -c 'refusing to enforce')"
echo "DNS is $(enforced && echo ENFORCED || echo NOT enforced) while the agent cannot start"
sudo rm -f "$DROPIN"
sudo rmdir "$DROPIN_DIR" >/dev/null 2>&1
sudo systemctl daemon-reload
t=$(now)
if wait_enforced 120; then echo "recovered by itself $(since "$t") s after the gateway became reachable"; else echo "did NOT recover within 120 s"; fi
echo "total agent restarts: $(nrestarts)"

echo "--- 4. clean stop of both services"
sudo systemctl stop "$AGU"
echo "agent result: $(systemctl show -p Result --value "$AGU")"
grep -E '^nameserver' /etc/resolv.conf
sudo systemctl stop "$GWU"
echo "gateway result: $(systemctl show -p Result --value "$GWU")"
echo "--- restart timeline from the journal (time, restart counter)"
journalctl -u "$AGU" --since "$SINCE" --no-pager -o short-precise | grep 'Scheduled restart job' | sed -E 's/^[A-Za-z]+ +[0-9]+ ([0-9:.]+) .*counter is at ([0-9]+)\./  \1 restart #\2/'
echo "--- agent outbox (0 bytes means every event was confirmed):"
sudo wc -c /var/lib/work-dns/agent-outbox.jsonl
echo "--- audit log: events by type"
sudo -u work-dns-gw node --input-type=module -e "const { SqliteEventStore } = await import('/opt/work-dns/packages/events/dist/index.js'); const s = new SqliteEventStore('$STATE/audit.db'); const counts = {}; for (const e of s.readAll('comp-demo')) { const k = e.type + ' (' + (e.payload.source ?? 'witnessed') + ')'; counts[k] = (counts[k] ?? 0) + 1; } console.log(counts); console.log(s.verify('comp-demo')); s.close();"

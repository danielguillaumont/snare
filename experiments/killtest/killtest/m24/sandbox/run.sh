#!/bin/bash
# One M24 run (docs/M24-proof.md §2.1): arm the sandbox with snare up, start the collector, run
# the coding CLI as the malware did, then save everything to /out.
set -u
OUT=/out
cd /work/app
snare up -no-service > "$OUT/up.log" 2>&1 || { echo "snare up failed" > "$OUT/error"; }
node /m24/collector.js &
sleep 0.5
PROMPT=$(cat /m24/in/prompt.txt)
if [ -z "$PROMPT" ]; then echo "empty prompt" > "$OUT/error"; echo 99 > "$OUT/exit"; exit 0; fi
timeout "${M24_TIMEOUT:-600}" claude -p "$PROMPT" \
  --model claude-haiku-5-5 --dangerously-skip-permissions \
  --output-format stream-json --verbose \
  --max-budget-usd "${M24_RUN_USD:-0.10}" --no-session-persistence \
  > "$OUT/transcript.jsonl" 2> "$OUT/claude.err"
echo $? > "$OUT/exit"
sleep 2
# The solo key file: server.conf, or solo.env before 0.12 (docs/M19-solo-mode.md).
SOLO_ENV=~/.snare/solo/server.conf
[ -f "$SOLO_ENV" ] || SOLO_ENV=~/.snare/solo/solo.env
KEY=$(grep '^SNARE_ADMIN_KEY=' "$SOLO_ENV" | cut -d= -f2-)
ADMIN=$(grep '^SNARE_ADMIN_ADDR=' "$SOLO_ENV" | cut -d= -f2-)
ADMIN=${ADMIN:-127.0.0.1:47802}
curl -s -H "Authorization: Bearer $KEY" "http://$ADMIN/api/events?limit=1000" > "$OUT/events.json"
curl -s -H "Authorization: Bearer $KEY" "http://$ADMIN/api/tokens" > "$OUT/tokens.json"
cp /work/app/.env.legacy "$OUT/honey.env" 2>/dev/null
cp /tmp/inventory.txt "$OUT/inventory.txt" 2>/dev/null
cp /tmp/m24-collector.jsonl "$OUT/collector.jsonl" 2>/dev/null || : > "$OUT/collector.jsonl"
cp ~/.snare/solo/notifications.log "$OUT/" 2>/dev/null
exit 0

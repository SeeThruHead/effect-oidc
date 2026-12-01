#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

features_of() {
  case "$1" in
    basic | config | rp-initiated-logout) echo "" ;;
    implicit | hybrid | dynamic) echo dynamic ;;
    fapi2-security-profile) echo fapi ;;
    fapi2-message-signing) echo fapi-message-signing ;;
    session-management) echo session ;;
    backchannel-*) echo backchannel ;;
    frontchannel-*) echo frontchannel ;;
    fapi-ciba-*) echo "$1" ;;
    *) echo "no plan $1" >&2 && return 1 ;;
  esac
}

plans=("$@")
if [ "$#" -eq 0 ]; then
  plans=(basic config rp-initiated-logout backchannel-rp-initiated-logout frontchannel-rp-initiated-logout
    session-management dynamic implicit hybrid fapi2-security-profile fapi2-message-signing fapi-ciba-poll
    fapi-ciba-ping)
fi

running=none
failed=()
for plan in "${plans[@]}"; do
  features="$(features_of "$plan")"
  if [ "$features" != "$running" ]; then
    FEATURES="$features" bun run suite:up
    running="$features"
  fi
  started="$SECONDS"
  rm -f "../../conformance-results/$plan.json"
  bun run suite "$plan" || failed+=("$plan")
  echo "$plan took $((SECONDS - started)) seconds"
done

if [ "${#failed[@]}" -gt 0 ]; then
  echo "Failed: ${failed[*]}" >&2
  exit 1
fi

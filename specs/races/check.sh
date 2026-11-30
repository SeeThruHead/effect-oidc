#!/usr/bin/env sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
cd "$here"

lean="${LEAN:-$(command -v lean || echo "$HOME/.elan/bin/lean")}"
if [ ! -x "$lean" ]; then
  echo "The race spec needs Lean 4: install elan, see lean-lang.org/install" >&2
  exit 1
fi

"$lean" Races.lean
echo "Races: every theorem holds"
staged=$(mktemp "$HOME/tmp/races.XXXXXX")
"$lean" --run Races.lean > "$staged"
count=$(grep -c '"name"' "$staged" || true)
if [ "$count" -eq 0 ]; then
  echo "Races: nothing generated; the committed file is untouched" >&2
  rm -f "$staged"
  exit 1
fi
mv "$staged" races.json
echo "Races: $count interleavings exported"

printf '{ "Races.lean": "%s" }\n' "$(sha256sum Races.lean | cut -d' ' -f1)" > checked-sources.json

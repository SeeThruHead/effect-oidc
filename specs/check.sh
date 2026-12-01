#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")"

lean="${LEAN:-$(command -v lean || echo "$HOME/.elan/bin/lean")}"
if [ ! -x "$lean" ]; then
  echo "The models need Lean 4: install elan, see lean-lang.org/install" >&2
  exit 1
fi

check() (
  cd "$1"
  "$lean" "$2.lean"
  echo "$2: every theorem holds"
  staged=$(mktemp)
  "$lean" --run "$2.lean" > "$staged"
  count=$(grep -c '"name"' "$staged" || true)
  if [ "$count" -eq 0 ]; then
    echo "$2: nothing generated; the committed file is untouched" >&2
    exit 1
  fi
  cat "$staged" > "$1.json"
  rm -f "$staged"
  echo "$2: $count interleavings exported"
  printf '{ "%s.lean": "%s" }\n' "$2" "$(sha256sum "$2.lean" | cut -d' ' -f1)" > checked-sources.json
)

check races Races
check endings Endings
check held Held

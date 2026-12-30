#!/usr/bin/env bash
# Fetch the upstream evtx-attack-samples corpus at the commit pinned in Article 1.
# The corpus is GPLv3 and is NOT redistributed in this repository.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
URL="${UPSTREAM_URL:-https://github.com/sbousseaden/evtx-attack-samples.git}"
COMMIT="${UPSTREAM_COMMIT:-4ceed2f4706daf601c212a8f91c113dd85349a2c}"
DEST="${1:-$ROOT/repo}"

if [ ! -d "$DEST/.git" ]; then
  mkdir -p "$(dirname "$DEST")"
  git clone "$URL" "$DEST"
fi
git -C "$DEST" checkout --detach "$COMMIT"
printf 'Fetched upstream corpus at %s -> %s\n' "$COMMIT" "$DEST"

#!/usr/bin/env bash
# Refresh the vendored semsec rules from upstream (maintainers only).
# Usage: scripts/sync-semsec.sh [commit-or-branch]
set -euo pipefail
ref="${1:-main}"
here="$(cd "$(dirname "$0")/.." && pwd)"
dest="$here/rules/semsec"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
git clone -q https://github.com/RobustaStudio/semsec.git "$tmp/semsec"
git -C "$tmp/semsec" checkout -q "$ref"
sha="$(git -C "$tmp/semsec" rev-parse HEAD)"
rm -f "$dest"/*.yaml
cp "$tmp/semsec"/*.yaml "$tmp/semsec/LICENSE" "$dest/"
python3 - "$dest/SOURCE.json" "$sha" <<'PY'
import json, sys
path, sha = sys.argv[1], sys.argv[2]
data = json.load(open(path))
data["commit"] = sha
json.dump(data, open(path, "w"), indent=2)
open(path, "a").write("\n")
PY
if command -v semgrep >/dev/null; then
  for f in "$dest"/*.yaml; do semgrep --metrics=off --validate --config "$f" >/dev/null; done
fi
echo "semsec rules at $sha"

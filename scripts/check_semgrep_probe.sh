#!/usr/bin/env bash
# Proves every rule in .semgrep.yml actually fires (rules whose path filters match nothing
# pass vacuously). Copies the deliberately bad probe files into a throwaway tree laid out
# like the repository and requires each rule ID to report at least once.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/src/mcpaudit/core" "$work/frontend/src"
cp "$root/.semgrep.yml" "$work/"
cp "$root/tests/security/semgrep_probe/probe_py.txt" "$work/src/mcpaudit/core/probe.py"
cp "$root/tests/security/semgrep_probe/probe_tsx.txt" "$work/frontend/src/probe.tsx"
cd "$work"
semgrep="${SEMGREP:-semgrep}"
$semgrep scan --config .semgrep.yml --metrics=off --disable-version-check --quiet --json . > out.json || true
expected=$(grep -E '^  - id: ' .semgrep.yml | sed 's/.*id: //' | sort)
fired=$(python3 -c 'import json; print("\n".join(sorted({r["check_id"].rsplit(".",1)[-1] for r in json.load(open("out.json"))["results"]})))')
missing=$(comm -23 <(echo "$expected") <(echo "$fired"))
if [ -n "$missing" ]; then echo "Semgrep rules that did not fire on the probe:"; echo "$missing"; exit 1; fi
echo "All $(echo "$expected" | wc -l) Semgrep rules fire on the probe."

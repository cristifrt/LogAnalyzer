#!/usr/bin/env bash
set -euo pipefail

UPDATE=0
if [[ "${1:-}" == "--update" ]]; then
    UPDATE=1
    shift
fi

BIN="${1:-build/analyzer}"
EXPECTED_DIR="tests/expected"

if [[ ! -x "$BIN" ]]; then
    echo "error: binary not found or not executable: $BIN" >&2
    exit 1
fi

shopt -s nullglob
inputs=(tests/*.tsv tests/*.log)
if [[ ${#inputs[@]} -eq 0 ]]; then
    echo "error: no test inputs found in tests/" >&2
    exit 1
fi

tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT

passed=0
failed=0
updated=0

if [[ $UPDATE -eq 1 ]]; then
    mkdir -p "$EXPECTED_DIR"
fi

for f in "${inputs[@]}"; do
    base=$(basename "$f")
    name="${base%.*}"
    exp_out="$EXPECTED_DIR/${name}.out"
    exp_err="$EXPECTED_DIR/${name}.err"
    got_out="$tmpdir/${name}.out"
    got_err="$tmpdir/${name}.err"

    "$BIN" < "$f" > "$got_out" 2> "$got_err"

    if [[ $UPDATE -eq 1 ]]; then
        cp "$got_out" "$exp_out"
        cp "$got_err" "$exp_err"
        echo "UPDATED $name"
        ((updated += 1))
        continue
    fi

    if [[ ! -f "$exp_out" || ! -f "$exp_err" ]]; then
        echo "FAIL $name (missing golden files; run with --update)"
        ((failed += 1))
        continue
    fi

    ok=1
    if ! diff -u "$exp_out" "$got_out"; then
        ok=0
    fi
    if ! diff -u "$exp_err" "$got_err"; then
        ok=0
    fi

    if [[ $ok -eq 1 ]]; then
        echo "PASS $name"
        ((passed += 1))
    else
        echo "FAIL $name"
        ((failed += 1))
    fi
done

if [[ $UPDATE -eq 1 ]]; then
    echo "Updated $updated golden test(s)."
    exit 0
fi

echo "Summary: $passed passed, $failed failed."
[[ $failed -eq 0 ]]

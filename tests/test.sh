#!/bin/bash

for f in tests/*.tsv; do
    echo "=== $f ==="
    $1 < "$f"
done
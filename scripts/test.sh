#!/bin/bash

for f in tests/*; do
    echo "=== $f ==="
    $1 < "$f"
done
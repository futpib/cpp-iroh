#!/usr/bin/env bash
# FTLC stores the source in the object but looks up user headers again
# at link time. Expand those headers so the archive survives make clean.
set -euo pipefail
compiler=${FTLC:-ftlc}
flags=()
sources=()
output=()
compile=()
while (($#)); do
    case $1 in
        -o) output=("$1" "$2"); shift ;;
        -include) flags+=("$1" "$2"); shift ;;
        *.cpp|*.c) sources+=("$1") ;;
        -std=*|-W*) flags+=("$1"); compile+=("$1") ;;
        *) flags+=("$1") ;;
    esac
    shift
done
tmp=$(mktemp -d)
trap 'rm -r "$tmp"' EXIT
units=()
for source in "${sources[@]}"; do
    unit=$tmp/${source##*/}
    "$compiler" "${flags[@]}" -E -P "$source" > "$unit"
    units+=("$unit")
done
"$compiler" "${compile[@]}" -c "${units[@]}" "${output[@]}"

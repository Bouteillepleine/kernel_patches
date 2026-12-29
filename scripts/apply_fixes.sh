#!/usr/bin/env bash
# Applies common/fixes/<kernel version>: fixes that have no CVE patch of their own.
# Same rules as the builders' CVE step: no fuzz, and a patch that neither applies
# nor is already there stops the build, unless the markers file explains it.
# usage: COMMON_KERNEL_FOLDER=... apply_fixes.sh
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${COMMON_KERNEL_FOLDER:?}"
KV=$(awk '/^VERSION *=/{v=$3} /^PATCHLEVEL *=/{print v "." $3; exit}' Makefile)
D="$REPO/common/fixes/$KV"
[ -d "$D" ] || { echo "no fixes for $KV"; exit 0; }
left=$(ls "$D" | grep -vxE '[0-9]{4}-[A-Za-z0-9-]+(\.v[0-9]+)?\.patch|markers' || true)
[ -z "$left" ] || { echo "::error::not read for $KV:" $left; exit 1; }
for n in $(ls "$D" | sed -nE 's/^([0-9]{4}-[A-Za-z0-9-]+)(\.v[0-9]+)?\.patch$/\1/p' | sort -u); do
  r=""
  for v in "$D/$n.patch" "$D/$n".v*.patch; do
    [ -f "$v" ] || continue
    if patch -p1 -R --dry-run -s -f -F0 < "$v" >/dev/null 2>&1; then r="already present"; break; fi
    if patch -p1 --dry-run -s -f -F0 < "$v" >/dev/null 2>&1; then
      patch -p1 -s -f -F0 --no-backup-if-mismatch < "$v"; r="applied $(basename "$v")"; break
    fi
  done
  if [ -z "$r" ]; then
    while IFS='|' read -r p f kind re; do
      [ "$p" = "$n" ] || continue
      if [ "$kind" = fixed ] && grep -qP -- "$re" "$f"; then r="already present (marker)"; break; fi
      if [ "$kind" = requires ] && ! grep -qsP -- "$re" "$f"; then r="not applicable"; break; fi
    done < "$D/markers"
  fi
  [ -n "$r" ] || { echo "::error::$n does not apply to this tree"; exit 1; }
  # A variant can reverse cleanly and still lack part of the fix.
  if [ "$r" != "not applicable" ] && [ -f "$D/markers" ]; then
    while IFS='|' read -r p f kind re; do
      [ "$p" = "$n" ] && [ "$kind" = must ] || continue
      grep -qsP -- "$re" $f || { echo "::error::$n: $r, but its check is not in $f"; exit 1; }
    done < "$D/markers"
  fi
  echo "$n: $r"
done

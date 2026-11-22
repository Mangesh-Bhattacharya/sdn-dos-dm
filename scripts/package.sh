#!/usr/bin/env bash
# Build the group deliverable: topology files and script code, without any VM image.
# Usage: ./scripts/package.sh   -> writes team7-sdn-dos-dm.zip in the repository root
set -euo pipefail
cd "$(dirname "$0")/.."
out=team7-sdn-dos-dm.zip
rm -f "$out"
git ls-files -z | grep -zv '^vm/.*\.\(box\|vmdk\|ova\|iso\)$' | xargs -0 zip -q "$out"
echo "wrote $out ($(du -h "$out" | cut -f1)), $(unzip -l "$out" | tail -1 | awk '{print $2}') files"

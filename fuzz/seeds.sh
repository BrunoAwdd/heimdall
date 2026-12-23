#!/usr/bin/env bash
# Real files to start from: bash fuzz/seeds.sh <target>
set -euo pipefail
cd "$(dirname "$0")/.."
target=$1
corpus=fuzz/corpus/$target
mkdir -p "$corpus"
fixtures=tests/fixtures
case $target in
  signature) find "$fixtures/spec" -name '*.sig' ;;
  # The first byte selects the file (fuzz_targets/store.rs); the fuzzer finds it.
  store) find "$fixtures/spec/bundle" catalog -type f ;;
  document) find README.md docs catalog "$fixtures" -name '*.md' ;;
  oms) find "$fixtures/oms" -name '*.sig' ;;
  approved)
    zeros() { head -c "$1" /dev/zero | base64 -w0; }
    printf 'heimdall-approved v1\napproved-at: 1800000000\nauthority: sha256:x\nplace: /a/skills\n%s b/SKILL.md\nsignature: %s\n' \
      "$(zeros 32)" "$(zeros 64)" > "$corpus/seed"
    ;;
  *) echo "no target $target" >&2; exit 1 ;;
esac | while IFS= read -r file; do
  cp "$file" "$corpus/$(printf %s "$file" | sha1sum | cut -c1-16)"
done

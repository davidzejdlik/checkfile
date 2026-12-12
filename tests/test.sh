#!/usr/bin/env bash
set -euo pipefail

BIN="${1:-./checkfile}"
if [ ! -x "$BIN" ]; then
  echo "Binary not executable: $BIN" >&2
  exit 1
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

pass=0
fail=0

expect_exit() {
  local expected="$1"
  local label="$2"
  shift 2
  set +e
  local out
  out="$("$BIN" "$@" 2>&1)"
  local rc=$?
  set -e
  if [ "$rc" -eq "$expected" ]; then
    echo "PASS: $label (exit=$rc)"
    pass=$((pass + 1))
  else
    echo "FAIL: $label (expected exit=$expected, got exit=$rc)" >&2
    echo "$out" >&2
    fail=$((fail + 1))
  fi
}

# --- Fixtures ---
mkdir -p "$TMP/src/sub dir" "$TMP/dst/sub dir" "$TMP/empty1" "$TMP/empty2" "$TMP/dir_target"
printf 'alpha\n' > "$TMP/src/a.txt"
printf 'beta\n' > "$TMP/src/sub dir/my file.txt"
printf 'gamma\n' > "$TMP/src/z_same_size.txt"
ln -s "a.txt" "$TMP/src/link_to_a"
ln -s "/nonexistent/target" "$TMP/src/broken_link"
cp -R "$TMP/src/." "$TMP/dst/"
cp "$TMP/src/a.txt" "$TMP/dir_target/a.txt"

# --- Version & help ---
expect_exit 0 "version flag" --version
expect_exit 0 "help flag" --help
if "$BIN" --help | grep -q -- "--update"; then
  echo "PASS: help includes --update"
  pass=$((pass + 1))
else
  echo "FAIL: help does not mention --update" >&2
  fail=$((fail + 1))
fi
expect_exit 2 "update rejects conflicting -g flag" -g --update
expect_exit 2 "update rejects positional args" --update "$TMP/src/a.txt"
expect_exit 2 "missing args"
expect_exit 2 "nonexistent source" "$TMP/nope.bin" "$TMP/src/a.txt"

# --- Single-file mode ---
expect_exit 0 "file match" "$TMP/src/a.txt" "$TMP/dst/a.txt"
expect_exit 0 "file vs directory target" "$TMP/src/a.txt" "$TMP/dir_target"
expect_exit 0 "same file warning still matches" "$TMP/src/a.txt" "$TMP/src/a.txt"

if command -v sha256sum >/dev/null 2>&1; then
  AHASH="$(sha256sum "$TMP/src/a.txt" | awk '{print toupper($1)}')"
else
  AHASH="$(shasum -a 256 "$TMP/src/a.txt" | awk '{print toupper($1)}')"
fi
expect_exit 0 "file vs raw uppercase sha256" "$TMP/src/a.txt" "$AHASH"

printf 'different length\n' > "$TMP/dir_target/a.txt"
expect_exit 1 "file size mismatch shortcut" "$TMP/src/a.txt" "$TMP/dir_target/a.txt"
expect_exit 1 "file mismatch with --full" -f "$TMP/src/a.txt" "$TMP/dir_target/a.txt"

# --- Folder mode ---
expect_exit 0 "folder match (nested + spaces + symlinks)" "$TMP/src" "$TMP/dst"
expect_exit 0 "empty folders match" "$TMP/empty1" "$TMP/empty2"

FHASH="$("$BIN" -q "$TMP/src" "$TMP/dst" | awk '/^Source:/ {print $2}')"
expect_exit 0 "folder vs folder sha256" "$TMP/src" "$FHASH"

# OS junk ignored by default, caught with -a
printf 'ds' > "$TMP/dst/.DS_Store"
printf 'appledouble' > "$TMP/dst/sub dir/._my file.txt"
printf 'thumbs' > "$TMP/dst/Thumbs.db"
expect_exit 0 "folder ignores OS junk by default" "$TMP/src" "$TMP/dst"
expect_exit 1 "folder catches OS junk with -a" -a "$TMP/src" "$TMP/dst"
rm -f "$TMP/dst/.DS_Store" "$TMP/dst/sub dir/._my file.txt" "$TMP/dst/Thumbs.db"

# Folder mismatches
printf 'BETAAA\n' > "$TMP/dst/sub dir/my file.txt"
printf 'GAMMA\n' > "$TMP/dst/z_same_size.txt"
rm -f "$TMP/dst/a.txt"
printf 'extra\n' > "$TMP/dst/extra.txt"
ln -sf "other.txt" "$TMP/dst/link_to_a"
expect_exit 1 "folder mismatch (size, hash, symlink, missing, extra)" "$TMP/src" "$TMP/dst"
expect_exit 1 "folder mismatch with -f" -f "$TMP/src" "$TMP/dst"

# --- Generate (-g) & Check (-c) ---
expect_exit 0 "generate single file .sha256" -g "$TMP/src/a.txt"
expect_exit 0 "verify single file .sha256" -c "$TMP/src/a.txt.sha256"
if command -v shasum >/dev/null 2>&1; then
  (cd "$TMP/src" && shasum -a 256 -c a.txt.sha256 >/dev/null)
  echo "PASS: shasum -a 256 -c compatibility (single file)"
  pass=$((pass + 1))
elif command -v sha256sum >/dev/null 2>&1; then
  (cd "$TMP/src" && sha256sum -c a.txt.sha256 >/dev/null)
  echo "PASS: sha256sum -c compatibility (single file)"
  pass=$((pass + 1))
fi

mkdir -p "$TMP/shoot/Mavic"
printf 'clip1' > "$TMP/shoot/Mavic/DJI_0001.mov"
printf 'clip2' > "$TMP/shoot/Mavic/DJI_0002.mov"
printf 'junk'  > "$TMP/shoot/Mavic/._DJI_0001.mov"
expect_exit 0 "generate folder checksums.sha256" -g "$TMP/shoot"
expect_exit 0 "verify folder checksums.sha256" -c "$TMP/shoot/checksums.sha256"

printf 'corrupt' > "$TMP/shoot/Mavic/DJI_0001.mov"
expect_exit 1 "verify detects corrupted file in checksums.sha256" -c "$TMP/shoot/checksums.sha256"

echo "---"
echo "Passed: $pass, Failed: $fail"
[ "$fail" -eq 0 ]

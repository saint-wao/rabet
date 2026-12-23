#!/bin/sh
# Cross-implementation test: the Rust tool and the independent Python
# reference must open each other's files, and both must reject a body forged
# by the recipient. Usage: interop/run.sh [path-to-rabet-binary]
set -eu
here=$(cd "$(dirname "$0")" && pwd)
R=${1:-$here/../target/release/rabet}
# This script changes directory, so a relative path must be made absolute.
R=$(cd "$(dirname "$R")" && pwd)/$(basename "$R")
PY="python3 -I $here/rabet3_ref.py"
work=$(mktemp -d)
cd "$work"
printf 'a-pass\n' > ap; printf 'b-pass\n' > bp; chmod 600 ap bp
$R keygen alice --moderate --passphrase-file ap >/dev/null 2>&1
$R keygen bob   --moderate --passphrase-file bp >/dev/null 2>&1
pass=0
check() { pass=$((pass + 1)); echo "ok $pass - $1"; }

for size in 0 1 4088 4089 65528 70000 200001; do
  head -c "$size" /dev/urandom > m$size
  $R seal --to bob.rpub --key alice.rkey --passphrase-file ap -o r$size.rabet m$size 2>/dev/null
  $PY open bob.rkey alice.rpub r$size.rabet pyout$size --pass bp
  cmp -s m$size pyout$size; check "Rust seals, Python opens ($size bytes)"
  $PY seal alice.rkey bob.rpub m$size p$size.rabet --pass ap
  $R open --key bob.rkey --from alice.rpub --passphrase-file bp -o rsout$size p$size.rabet 2>/dev/null
  cmp -s m$size rsout$size; check "Python seals, Rust opens ($size bytes)"
done

# A recipient re-encrypts a different body under the real keys and keeps the
# sender's signatures. Both implementations must reject it.
$PY forge bob.rkey alice.rpub r1.rabet forged.rabet --pass bp
if $R open --key bob.rkey --from alice.rpub --passphrase-file bp -o f1 forged.rabet 2>err; then
  echo "not ok - Rust accepted a recipient forgery"; exit 1
fi
grep -q "cannot open" err; check "Rust rejects a recipient forgery (uniform error)"
test ! -e f1; check "and writes no output"
if $PY open bob.rkey alice.rpub forged.rabet f2 --pass bp 2>err; then
  echo "not ok - Python accepted a recipient forgery"; exit 1
fi
grep -q "rejected: Open" err; check "Python rejects the same forgery"

cd /; rm -r "$work"
echo "all $pass interop checks passed"

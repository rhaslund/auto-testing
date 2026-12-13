#!/usr/bin/env bash
# Run the native EC 12+4 historical-delete metadata regressions.
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "Usage: $0 RUSTFS_CHECKOUT" >&2
  exit 2
fi

cd -- "$1"
if ! git ls-files --error-unmatch crates/ecstore/src/set_disk/ops/delete_recovery.rs >/dev/null 2>&1; then
  echo "Pass the root of a RustFS source checkout." >&2
  exit 2
fi

for test in historical_delete_metadata_split_preserves_external_shards \
            historical_delete_metadata_subquorum_preserves_protected_inline_backups; do
  cargo nextest run --locked -p rustfs-ecstore --lib --no-tests fail \
    -E "test(=set_disk::ops::delete_recovery::tests::$test)"
done

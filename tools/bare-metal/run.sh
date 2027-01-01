#!/usr/bin/env bash
# Link a downstream application with no allocator or OS, then run it in QEMU.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$here/../.."
build="${CARGO_TARGET_DIR:-$root/target}/bare-metal"

run_board() {
    local target="$1" script="$2"
    local out="$build/$target/release"
    shift 2
    cargo build --manifest-path "$root/Cargo.toml" --target-dir "$build" \
        --lib --release --target "$target" --no-default-features --features hash,cipher,der
    rustc --edition=2024 --target "$target" -C opt-level=2 -C panic=abort \
        -C "link-arg=-T$here/$script.ld" --extern "purecrypto=$out/libpurecrypto.rlib" \
        "$here/smoke.rs" -o "$out/smoke"
    # A guest that never reaches SYS_EXIT_EXTENDED must fail the test too.
    timeout 20s qemu-system-aarch64 -nographic -nic none -semihosting-config enable=on,target=native \
        "$@" -kernel "$out/smoke"
    echo "PASS $target"
}

run_board thumbv6m-none-eabi thumb -M microbit
run_board thumbv7em-none-eabi thumb -M mps2-an386
run_board aarch64-unknown-none-softfloat virt -M virt -cpu cortex-a53
run_board aarch64-unknown-none virt -M virt -cpu cortex-a53

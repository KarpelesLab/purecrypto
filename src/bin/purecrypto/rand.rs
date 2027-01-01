//! `purecrypto rand <nbytes>` — emit cryptographically secure random bytes.

use crate::util::{Args, die, reject_extra_positionals, write_generated};
use purecrypto::rng::{OsRng, RngCore};

/// Keep the existing 1 GiB per-invocation limit.
const MAX_RAND_BYTES: usize = 1 << 30;

pub(crate) fn run(args: Args) {
    let args = args.declare(
        &["-out"],
        &["-binary"],
        "usage: purecrypto rand NBYTES [-binary] [-out FILE]",
    );
    let pos = args.positionals();
    let Some(&n) = pos.first() else {
        die("usage: purecrypto rand <nbytes> [--binary] [-out file]");
    };
    reject_extra_positionals(&pos, 1);
    let n: usize = n
        .parse()
        .unwrap_or_else(|_| die(format!("invalid byte count: {n}")));
    if n > MAX_RAND_BYTES {
        die(format!(
            "byte count {n} exceeds the {MAX_RAND_BYTES}-byte cap"
        ));
    }

    // Treat files and raw stdout as private. Interactive hex output
    // remains available on a terminal.
    let dest = args.value("-out");
    let binary = args.flag("-binary");
    let private = binary || matches!(dest, Some(p) if p != "-");
    write_generated(dest, private, binary, n, |buf| OsRng.fill_bytes(buf));
}

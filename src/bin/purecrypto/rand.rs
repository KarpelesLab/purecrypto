//! `purecrypto rand <nbytes>` — emit cryptographically secure random bytes.

use crate::codec::OutputFormat;
use crate::util::{Args, die, reject_extra_positionals};
use purecrypto::rng::{OsRng, RngCore};

/// Keep the existing 1 GiB per-invocation limit.
const MAX_RAND_BYTES: usize = 1 << 30;

pub(crate) fn run(args: Args) {
    let args = args.declare(
        &["-out"],
        &["-binary", "-base64", "-base64url"],
        "usage: purecrypto rand NBYTES [-binary | -base64 | -base64url] [-out FILE]",
    );
    let format = OutputFormat::from_args(&args);
    let pos = args.positionals();
    let Some(&n) = pos.first() else {
        die("usage: purecrypto rand NBYTES [-binary | -base64 | -base64url] [-out FILE]");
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

    format.generate(args.value("-out"), true, n, |buf| OsRng.fill_bytes(buf));
}

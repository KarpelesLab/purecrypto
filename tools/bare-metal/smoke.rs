//! A freestanding application. See run.sh for the link and execution steps.
#![no_std]
#![no_main]

use core::{arch::asm, hint::black_box};
use purecrypto::{
    cipher::{Aes128, BlockCipher},
    der::Base64,
    hash::sha256,
    hex,
};

// QEMU boots this machine at EL1. Set a stack above the image, and allow
// floating point and SIMD only on the target whose ABI requires them.
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    r#"
    .section .boot, "ax"
    .global _start
    _start:
      mov x0, #0x40200000
      mov sp, x0
      mov x0, #{fp}
      msr cpacr_el1, x0
      isb
      bl reset
"#,
    fp = const if cfg!(target_feature = "neon") { 3 << 20 } else { 0 }
);

// Arm semihosting SYS_EXIT_EXTENDED takes a pointer to two target words.
// The first selects ADP_Stopped_ApplicationExit. The second is the exit code.
fn exit(code: usize) -> ! {
    let block = [0x20026, code];
    // SAFETY: QEMU reads the live block at the trap and terminates the VM.
    unsafe {
        #[cfg(target_arch = "arm")]
        asm!("bkpt #0xab", in("r0") 0x20usize, in("r1") block.as_ptr(), options(noreturn));
        #[cfg(target_arch = "aarch64")]
        asm!("hlt #0xf000", in("x0") 0x20usize, in("x1") block.as_ptr(), options(noreturn));
    }
}

#[cfg(target_arch = "arm")]
#[unsafe(no_mangle)]
pub extern "C" fn fault() -> ! {
    exit(2)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    exit(1)
}

#[unsafe(no_mangle)]
pub extern "C" fn reset() -> ! {
    let digest = sha256(black_box(b"abc"));
    let mut buf = [0; 64];
    let mut out = [0; 32];
    let encoded = hex::encode_into(&digest, &mut buf).unwrap();
    assert!(encoded == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    assert!(hex::decode_into(black_box(encoded.as_bytes()), &mut out).unwrap() == digest);
    for (codec, expected) in [
        (
            Base64::Standard,
            "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=",
        ),
        (
            Base64::UrlSafe,
            "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0",
        ),
    ] {
        let encoded = codec.encode_into(&digest, &mut buf).unwrap();
        assert!(encoded == expected);
        out.fill(0);
        assert!(
            codec
                .decode_into(black_box(encoded.as_bytes()), &mut out)
                .unwrap()
                == digest
        );
    }

    // AES-128 known answer for the all-zero key and block.
    let aes = Aes128::new(black_box(&[0; 16]));
    let mut block = [0; 16];
    aes.encrypt_block(&mut block);
    assert!(hex::encode_into(&block, &mut buf).unwrap() == "66e94bd4ef8a2c3b884cfa59ca342b2e");
    aes.decrypt_block(&mut block);
    assert!(block == [0; 16]);
    exit(0)
}

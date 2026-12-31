use std::env;
use std::process::Command;

fn has_allocator_api() -> bool {
    // Probe the host std so cross builds do not need to pass target flags or
    // link a target binary. The API's stability is shared across targets.
    let output = Command::new(env::var_os("RUSTC").expect("Cargo sets RUSTC"))
        .args(["--crate-type=lib", "--emit=metadata", "--out-dir"])
        .arg(env::var_os("OUT_DIR").expect("Cargo sets OUT_DIR"))
        .arg("build/allocator_probe.rs")
        .output()
        .expect("failed to run rustc for the allocator API probe");
    output.status.success()
}

fn main() {
    println!("cargo::rustc-check-cfg=cfg(dryoc_native_tests)");
    println!("cargo::rustc-check-cfg=cfg(dryoc_stream_kernel)");
    println!("cargo::rustc-check-cfg=cfg(dryoc_salsa20_kernel)");
    println!("cargo::rustc-check-cfg=cfg(dryoc_edwards_neon)");

    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_endian = env::var("CARGO_CFG_TARGET_ENDIAN").unwrap_or_default();
    let miri = env::var_os("CARGO_CFG_MIRI").is_some();
    println!("cargo::rerun-if-env-changed=CARGO_CFG_MIRI");

    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-changed=build/allocator_probe.rs");
    println!("cargo::rustc-check-cfg=cfg(dryoc_has_allocator_api)");
    if env::var_os("CARGO_FEATURE_PROTECTED").is_some() && has_allocator_api() {
        println!("cargo::rustc-cfg=dryoc_has_allocator_api");
    }

    // Miri cannot execute the C libraries used by native compatibility tests.
    if !miri && !(target_arch == "wasm32" && target_os == "unknown") {
        println!("cargo::rustc-cfg=dryoc_native_tests");
    }

    let target_features = env::var("CARGO_CFG_TARGET_FEATURE").unwrap_or_default();
    let has_target_feature = |name| target_features.split(',').any(|feature| feature == name);
    // The NEON Edwards basepoint lookup, which indexes bytes within native
    // 64-bit limbs, and the X25519 ladder with a NEON half. Big-endian targets
    // use the scalar code for both regardless of NEON support.
    if target_arch == "aarch64" && target_endian == "little" && has_target_feature("neon") {
        println!("cargo::rustc-cfg=dryoc_edwards_neon");
    }

    // Targets with an architecture-specific stream-cipher kernel module
    // (`chacha20_*`/`salsa20_*` NEON, AVX or WebAssembly `simd128`): the
    // drivers in `chacha20` and `salsa20` and the shared `stream::Dest`
    // plumbing are compiled for these. Miri cannot interpret the NEON
    // shift-insert intrinsics used on AArch64. WebAssembly has no runtime
    // feature detection, so its kernels need `simd128` at compile time.
    let stream_kernel = target_arch == "x86_64"
        || (target_arch == "aarch64" && target_endian == "little" && !miri)
        || (target_arch == "wasm32" && has_target_feature("simd128"));
    if stream_kernel {
        println!("cargo::rustc-cfg=dryoc_stream_kernel");
    }
    // Salsa20 also has a portable-SIMD kernel for the other targets.
    let portable_simd = env::var_os("CARGO_FEATURE_SIMD_BACKEND").is_some()
        && env::var_os("CARGO_FEATURE_NIGHTLY").is_some();
    if stream_kernel || portable_simd {
        println!("cargo::rustc-cfg=dryoc_salsa20_kernel");
    }
}

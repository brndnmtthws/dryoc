fn main() {
    let mut config = pkg_config::Config::new();
    config.atleast_version("3.5");
    let openssl = config
        .cargo_metadata(false)
        .probe("libcrypto")
        .expect("OpenSSL 3.5 or later (libcrypto) is required");
    cc::Build::new()
        .file("openssl.c")
        .includes(openssl.include_paths)
        .warnings_into_errors(true)
        .compile("slh_dsa_bench_openssl");
    // A static linker must see the shim before the library that satisfies its
    // EVP symbols.
    config.cargo_metadata(true).probe("libcrypto").unwrap();
    println!("cargo:rerun-if-changed=openssl.c");
}

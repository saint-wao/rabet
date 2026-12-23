//! Generate bindings to the *installed* liboqs and link against it.
//!
//! The `oqs-sys` crate always compiles its own bundled copy of liboqs, which
//! at the time of writing is 0.13: it lacks the FIPS 205 SLH-DSA parameter
//! sets and has the pre-ISO FrodoKEM. Rabet needs liboqs 0.17 or later, so it
//! binds to whatever pkg-config finds and refuses anything older. bindgen
//! reads the real headers, so the struct layouts can never drift from the
//! library being linked.

use std::env;
use std::path::PathBuf;

const MIN_LIBOQS: &str = "0.17.0";

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=PKG_CONFIG_PATH");

    let library = pkg_config::Config::new()
        .atleast_version(MIN_LIBOQS)
        .probe("liboqs")
        .unwrap_or_else(|error| {
            panic!(
                "Rabet needs liboqs >= {MIN_LIBOQS}, found through pkg-config.\n\
                 Build liboqs from https://github.com/open-quantum-safe/liboqs and set \
                 PKG_CONFIG_PATH to the directory holding liboqs.pc.\n{error}"
            )
        });

    // Embed the library directory as an rpath so tests and the CLI run
    // without LD_LIBRARY_PATH. Packagers can override this.
    for path in &library.link_paths {
        println!("cargo:rustc-link-arg=-Wl,-rpath,{}", path.display());
    }

    let mut builder = bindgen::Builder::default()
        .header_contents("rabet_oqs.h", "#include <oqs/oqs.h>\n")
        .allowlist_function(
            "OQS_(init|KEM_new|KEM_free|KEM_keypair|KEM_encaps|KEM_decaps|\
             SIG_new|SIG_free|SIG_keypair|SIG_sign|SIG_verify|version|\
             randombytes_custom_algorithm)",
        )
        .allowlist_type("OQS_KEM|OQS_SIG|OQS_STATUS")
        .layout_tests(true)
        .generate_comments(false);
    for include in &library.include_paths {
        builder = builder.clang_arg(format!("-I{}", include.display()));
    }
    let bindings = builder
        .generate()
        .expect("bindgen could not read the liboqs headers");
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    bindings
        .write_to_file(out.join("oqs_bindings.rs"))
        .expect("could not write liboqs bindings");
}

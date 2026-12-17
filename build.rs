//! Build script: the private-build signature hook.
//!
//! Mirrors the Python original's optional `signatures_local.py` import. If an
//! operator drops a `src/signatures_local.rs` into their private build, this
//! script sets `cfg(signatures_local)` and that module is compiled into the
//! fingerprint engine (EXTRA_MARKERS / EXTRA_HIDDEN_PATHS / extra_hits). The
//! public tree ships without the file, so `cfg(signatures_local)` is off and
//! the engine stays generic — no private signatures ever get published.
//!
//! `src/signatures_local.rs` is gitignored; `src/signatures_local.rs.example`
//! documents the contract.

use std::path::Path;

fn main() {
    // Declare the custom cfg so rustc's unexpected-cfg lint stays quiet
    // whether or not the private module is present.
    println!("cargo::rustc-check-cfg=cfg(signatures_local)");

    // Recompile when the private module appears or disappears.
    println!("cargo::rerun-if-changed=src/signatures_local.rs");

    if Path::new("src/signatures_local.rs").exists() {
        println!("cargo::rustc-cfg=signatures_local");
    }
}

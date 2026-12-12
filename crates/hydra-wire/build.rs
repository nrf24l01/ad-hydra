//! Generate the canonical protobuf module.
//!
//! `prost`'s derives place panic locations on the file they are expanded in, so
//! the generated module's path is embedded in every binary that links this
//! crate. Cargo's own `OUT_DIR` lives under the absolute target directory, which
//! would make otherwise identical builds differ whenever `CARGO_TARGET_DIR`
//! changes. Generating into a repository-relative directory instead keeps that
//! string stable: `src/lib.rs` resolves `include!` against its own directory, so
//! neither the target directory nor the checkout location reaches the binary.
//!
//! The single canonical package (`hydra.guard.v1`) is compiled by this build
//! script into this one directory. 2026-12-12: the proxy data plane was removed;
//! `guard.proto` absorbed the shared types and there is one proto, one module.
use std::{env, fs, path::PathBuf};

/// From this crate's manifest directory to `<repository>/target/generated/hydra-wire`.
/// `.gitignore` already covers `target/`.
const BUILD_OUT_DIR: &str = "../../target/generated/hydra-wire";
/// The same directory as seen from `src/lib.rs`, where rustc resolves `include!`.
/// Both spellings name one location; only this one reaches the compiled binary.
const INCLUDE_OUT_DIR: &str = "../../../target/generated/hydra-wire";
const GUARD_PROTO: &str = "../../contracts/hydra/guard/v1/guard.proto";
/// Generated module file for the canonical package.
const MODULE: &str = "hydra.guard.v1.rs";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("manifest path"));
    println!("cargo:rerun-if-changed={GUARD_PROTO}");
    let out_dir = manifest.join(BUILD_OUT_DIR);
    fs::create_dir_all(&out_dir)?;
    // The two spellings are resolved from different bases, one directory level
    // apart. Proving they name this one directory here turns a wrong constant
    // into a build-script failure instead of a missing `include!`.
    assert_eq!(
        out_dir.canonicalize()?,
        manifest.join("src").join(INCLUDE_OUT_DIR).canonicalize()?,
        "BUILD_OUT_DIR and INCLUDE_OUT_DIR must name the same directory"
    );
    let published = out_dir.join(MODULE);
    // Cargo only fingerprints this script's own `OUT_DIR`. Without declaring the
    // published module as an input too, deleting `target/generated` leaves a
    // fresh build script that never regenerates the file the crate includes.
    println!("cargo:rerun-if-changed={}", published.display());
    // Builds with different target directories share this path, so compile into a
    // private staging directory and publish the module with one rename: a
    // concurrent reader never observes a partial file.
    let staging = out_dir.join(format!(".staging-{}", std::process::id()));
    fs::create_dir_all(&staging)?;
    let compiled = tonic_build::configure()
        .out_dir(&staging)
        .compile_protos(&[GUARD_PROTO], &["../../contracts"]);
    if let Err(error) = compiled {
        let _ = fs::remove_dir_all(&staging);
        return Err(error.into());
    }
    let staged = staging.join(MODULE);
    // Republishing identical bytes would bump the mtime watched above and make
    // every later build rerun this script.
    if fs::read(&staged)? != fs::read(&published).unwrap_or_default() {
        fs::rename(&staged, &published)?;
    }
    assert!(
        fs::metadata(&published)?.len() > 0,
        "generated module missing after publish: {}",
        published.display()
    );
    fs::remove_dir_all(&staging)?;
    // `src/lib.rs` includes `concat!(env!("OUT_DIR"), "/hydra.guard.v1.rs")`.
    println!("cargo:rustc-env=OUT_DIR={INCLUDE_OUT_DIR}");
    Ok(())
}

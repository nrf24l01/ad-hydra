//! Generate the canonical protobuf modules.
//!
//! `prost`'s derives place panic locations on the file they are expanded in, so
//! the generated module's path is embedded in every binary that links this
//! crate. Cargo's own `OUT_DIR` lives under the absolute target directory, which
//! would make otherwise identical builds differ whenever `CARGO_TARGET_DIR`
//! changes. Generating into a repository-relative directory instead keeps that
//! string stable: `src/lib.rs` resolves `include!` against its own directory, so
//! neither the target directory nor the checkout location reaches the binary.
//!
//! Both canonical packages (`hydra.proxy.v1` and `hydra.guard.v1`) are compiled
//! by this one build script into this one directory. `guard.proto` imports
//! `proxy.proto`, so a single `tonic_build` invocation resolves the import and
//! emits both modules; the proxy module's output is unchanged by the addition
//! (ADR-041 §11 binding conditions).
use std::{env, fs, path::PathBuf};

/// From this crate's manifest directory to `<repository>/target/generated/hydra-wire`.
/// `.gitignore` already covers `target/`.
const BUILD_OUT_DIR: &str = "../../target/generated/hydra-wire";
/// The same directory as seen from `src/lib.rs`, where rustc resolves `include!`.
/// Both spellings name one location; only this one reaches the compiled binary.
const INCLUDE_OUT_DIR: &str = "../../../target/generated/hydra-wire";
const PROXY_PROTO: &str = "../../contracts/hydra/proxy/v1/proxy.proto";
const GUARD_PROTO: &str = "../../contracts/hydra/guard/v1/guard.proto";
/// Generated module files, one per canonical package.
const MODULES: [&str; 2] = ["hydra.proxy.v1.rs", "hydra.guard.v1.rs"];

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("manifest path"));
    println!("cargo:rerun-if-changed={PROXY_PROTO}");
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
    let published: Vec<PathBuf> = MODULES.iter().map(|name| out_dir.join(name)).collect();
    // Cargo only fingerprints this script's own `OUT_DIR`. Without declaring the
    // published modules as inputs too, deleting `target/generated` leaves a
    // fresh build script that never regenerates the files the crate includes.
    for module in &published {
        println!("cargo:rerun-if-changed={}", module.display());
    }
    // Builds with different target directories share this path, so compile into a
    // private staging directory and publish each module with one rename: a
    // concurrent reader never observes a partial file.
    let staging = out_dir.join(format!(".staging-{}", std::process::id()));
    fs::create_dir_all(&staging)?;
    let compiled = tonic_build::configure()
        .out_dir(&staging)
        .compile_protos(&[PROXY_PROTO, GUARD_PROTO], &["../../contracts"]);
    if let Err(error) = compiled {
        let _ = fs::remove_dir_all(&staging);
        return Err(error.into());
    }
    for (name, target) in MODULES.iter().zip(&published) {
        let staged = staging.join(name);
        // Republishing identical bytes would bump the mtime watched above and make
        // every later build rerun this script.
        if fs::read(&staged)? != fs::read(target).unwrap_or_default() {
            fs::rename(&staged, target)?;
        }
        assert!(
            fs::metadata(target)?.len() > 0,
            "generated module missing after publish: {}",
            target.display()
        );
    }
    fs::remove_dir_all(&staging)?;
    // `src/lib.rs` includes `concat!(env!("OUT_DIR"), "/hydra.proxy.v1.rs")` and
    // the guard module the same way.
    println!("cargo:rustc-env=OUT_DIR={INCLUDE_OUT_DIR}");
    Ok(())
}

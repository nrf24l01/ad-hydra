//! Export the pinned kernel-object digest for `--features kernel`.
//!
//! The object itself is `include_bytes!`-ed by the `kernel` feature at the fixed
//! repository path `target/generated/hydra-ebpf/guard-ebpf.o`. This script only
//! publishes the matching SHA-256 so `option_env!` can compare it to an operator
//! pin. The ordinary build does nothing: no BPF object, no nightly, no root.
//!
//! Rebuild correctness: `include_bytes!` already registers the object in cargo's
//! dep-info, but that is not enough when the object is *replaced* by a peer build
//! with the same path — a cached feature build could re-embed the old bytes. This
//! script therefore declares `rerun-if-changed` for both the object and its digest
//! (canonicalized, so a symlinked path still tracks the real file), and for the
//! kernel-feature flag. The runtime SHA in `GuardStatus` is computed from the
//! embedded bytes themselves (`sha256_hex(EMBEDDED_OBJECT)`), never from this
//! file, so a stale/mismatched digest cannot be reported as a loaded object.
use std::{env, fs, path::Path, path::PathBuf};

const OBJECT: &str = "../../target/generated/hydra-ebpf/guard-ebpf.o";
const DIGEST: &str = "../../target/generated/hydra-ebpf/guard-ebpf.o.sha256";

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("manifest dir"));
    let object = manifest.join(OBJECT);
    let digest = manifest.join(DIGEST);
    // Watch both the literal path and its canonical target. Watching the
    // canonical path is what makes a *replaced* object (new inode at the same
    // path) invalidate a cached feature build instead of re-embedding the old
    // bytes.
    for path in [&object, &digest] {
        println!("cargo:rerun-if-changed={}", path.display());
        if let Ok(canonical) = path.canonicalize() {
            println!("cargo:rerun-if-changed={}", canonical.display());
        }
    }
    println!("cargo:rerun-if-env-changed=CARGO_FEATURE_KERNEL");
    if env::var_os("CARGO_FEATURE_KERNEL").is_none() {
        return;
    }
    let Ok(contents) = fs::read_to_string(&digest) else {
        println!(
            "cargo:warning=kernel feature enabled without {}; the build will refuse to embed an unverified object",
            digest.display()
        );
        return;
    };
    // `<sha256>  <file>` — the digest is the first field.
    if let Some(value) = contents.split_whitespace().next()
        && value.len() == 64
        && value.chars().all(|c| c.is_ascii_hexdigit())
    {
        println!("cargo:rustc-env=HYDRA_GUARD_EBPF_SHA256={value}");
    } else {
        println!("cargo:warning=malformed kernel object digest file; no pin exported");
    }
    // A digest file must describe the object it sits next to; if it names a
    // different file the artifact is ambiguous, so warn rather than silently
    // pin the wrong identity.
    if let Some(named) = contents.split_whitespace().nth(1)
        && Path::new(named).file_name() != object.file_name()
    {
        println!(
            "cargo:warning=kernel digest file names {named:?}, not the embedded object; the pin may be stale"
        );
    }
}

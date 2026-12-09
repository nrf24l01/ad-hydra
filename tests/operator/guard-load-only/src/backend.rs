//! Real Aya 0.16 backend: the same loader the production Guard uses.
//!
//! `AyaBackend::load_object` calls `EbpfLoader::load`, which parses the object and
//! **creates the maps** (needs `CAP_BPF`). `load_program` performs
//! `SchedClassifier::load()`, i.e. `BPF_PROG_LOAD` so the kernel verifier runs.
//! Nothing is attached or pinned; the `Ebpf` (and every map/program fd) closes on
//! `Drop`.
//!
//! This module is compiled into the tool, but its real `EbpfLoader::load` is only
//! ever reached by the CLI at operator runtime — never by the unit tests, which
//! inject a mock backend (see `tests.rs`).

use crate::{Backend, ObjectNames, ProgramFailure};
use aya::programs::{ProgramError, SchedClassifier};
use aya::{Ebpf, EbpfLoader, VerifierLogLevel};

/// The production Aya loader backend.
pub struct AyaBackend {
    object: Option<Ebpf>,
}

impl AyaBackend {
    pub fn new() -> Self {
        Self { object: None }
    }
}

impl Default for AyaBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl Backend for AyaBackend {
    fn parse(&self, bytes: &[u8]) -> Result<ObjectNames, String> {
        parse_object_names(bytes)
    }

    fn load_object(&mut self, bytes: &[u8]) -> Result<(), String> {
        let mut loader = EbpfLoader::new();
        // Verifier log level: BASIC (`DEBUG` = kernel `log_level` bit 1), NOT
        // `VERBOSE|STATS` (= bits 3|4 = level 7). The max-verbosity level makes the
        // kernel write an enormous per-instruction state dump that fills the log
        // buffer (~8 KiB + "[truncated]") *before* the final fatal verdict line, and
        // returns `EACCES` — which does not grow Aya's buffer (Aya grows on `ENOSPC`
        // only, via one 10 KiB retry). Basic level emits the rejection reason
        // without the state spam, so the fatal line fits. `log()` below still
        // tail-retains bounded text as a fallback if it ever overflows.
        loader.verifier_log_level(VerifierLogLevel::DEBUG);
        let object = loader.load(bytes).map_err(|error| error.to_string())?;
        self.object = Some(object);
        Ok(())
    }

    fn load_program(&mut self, name: &str) -> Result<(), ProgramFailure> {
        let object = self.object.as_mut().ok_or(ProgramFailure::Missing)?;
        let program: &mut SchedClassifier = match object.program_mut(name) {
            Some(program) => program
                .try_into()
                .map_err(|error: ProgramError| ProgramFailure::Type(error.to_string()))?,
            None => return Err(ProgramFailure::Missing),
        };
        match program.load() {
            Ok(()) => Ok(()),
            // A program loaded by an earlier probe is still loaded; treat as loaded.
            Err(ProgramError::AlreadyLoaded) => Ok(()),
            Err(error) => Err(ProgramFailure::Load(error.to_string())),
        }
    }
}

/// Pure object parse via `aya-obj` (no syscalls): recover map and program names.
pub fn parse_object_names(bytes: &[u8]) -> Result<ObjectNames, String> {
    let object = aya_obj::Object::parse(bytes).map_err(|error| error.to_string())?;
    let mut maps: Vec<String> = object.maps.keys().cloned().collect();
    let mut programs: Vec<String> = object.programs.keys().cloned().collect();
    maps.sort();
    programs.sort();
    Ok(ObjectNames { maps, programs })
}

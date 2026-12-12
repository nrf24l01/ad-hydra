//! Private, bounded program files. Candidates are never visible as active rules.
use super::*;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs,
    io::{ErrorKind, Read, Write},
    os::unix::fs::OpenOptionsExt,
};

const LIMIT: usize = 65536;
const MAX_FILES: usize = 16;

struct Candidate(PathBuf);
impl Drop for Candidate {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

impl PythonPool {
    pub fn hashes(&self) -> std::io::Result<HashMap<String, String>> {
        // Recover a deleted root, but never trust a replacement with unsafe ownership or mode.
        prepare_program_root(&self.config.program_root).map_err(std::io::Error::other)?;
        let mut hashes = HashMap::new();
        for (index, entry) in fs::read_dir(&self.config.program_root)?.enumerate() {
            if index >= 128 {
                return Err(std::io::Error::other("program directory limit"));
            }
            let entry = entry?;
            let name = entry.file_name();
            let Some(id) = name
                .to_str()
                .and_then(|s| s.strip_suffix(".py"))
                .filter(|id| valid_id(id))
            else {
                continue;
            };
            if !entry.file_type()?.is_file() {
                continue;
            }
            if hashes.len() >= MAX_FILES {
                return Err(std::io::Error::other("program count limit"));
            }
            let mut data = Vec::new();
            match fs::File::open(entry.path()) {
                Ok(f) => {
                    f.take((LIMIT + 1) as u64).read_to_end(&mut data)?;
                }
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            }
            hashes.insert(id.into(), format!("{:x}", Sha256::digest(data)));
        }
        Ok(hashes)
    }

    pub async fn store(
        &self,
        id: &str,
        source: &[u8],
        validate_only: bool,
    ) -> Result<String, &'static str> {
        if !valid_id(id) {
            return Err("invalid_rule_id");
        }
        if source.len() > LIMIT {
            return Err("oversize");
        }
        if std::str::from_utf8(source).is_err() {
            return Err("syntax_error");
        }
        let _lock = self.writes.try_lock().map_err(|_| "busy")?;
        let hashes = self.hashes().map_err(|_| "storage_error")?;
        if hashes.len() >= MAX_FILES && !hashes.contains_key(id) {
            return Err("program_limit");
        }
        let root = self.config.program_root.join(".validation");
        prepare_program_root(&root).map_err(|_| "storage_error")?;
        let file = Candidate(root.join(format!("{id}.py")));
        // A crash can leave a candidate. Only Guard has write access here.
        let _ = fs::remove_file(&file.0);
        {
            let mut out = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&file.0)
                .map_err(|_| "storage_error")?;
            out.write_all(source)
                .and_then(|_| out.sync_all())
                .map_err(|_| "storage_error")?;
        }
        let options = SpawnOptions {
            program_root: root,
            runtime: Runtime::Python,
        };
        let request = CheckRequest {
            metadata: Metadata {
                rule_id: id.into(),
                kind: "validate".into(),
                ..Default::default()
            },
            payload: Vec::new(),
        };
        match self.workers[MAX_PYTHON_WORKERS - 1]
            .validate_once(&options, &request)
            .await
            .map_err(SupervisorError::as_str)?
        {
            Decision::Failure(reason) => return Err(failure_code(&reason)),
            Decision::NoMatch => return Err("worker_error"),
            Decision::Match => {}
        }
        if !validate_only {
            fs::rename(&file.0, self.program_path(id)).map_err(|_| "storage_error")?;
            self.sync_root()?;
        }
        Ok(format!("{:x}", Sha256::digest(source)))
    }

    fn sync_root(&self) -> Result<(), &'static str> {
        fs::File::open(&self.config.program_root)
            .and_then(|f| f.sync_all())
            .map_err(|_| "storage_error")
    }

    pub fn remove(&self, id: &str) -> Result<String, &'static str> {
        if !valid_id(id) {
            return Err("invalid_rule_id");
        }
        let _lock = self.writes.try_lock().map_err(|_| "busy")?;
        match fs::remove_file(self.program_path(id)) {
            Ok(()) => self.sync_root()?,
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(_) => return Err("storage_error"),
        }
        Ok(String::new())
    }
}

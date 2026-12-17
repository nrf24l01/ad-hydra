use argon2::{
    Argon2, PasswordHasher, PasswordVerifier,
    password_hash::{PasswordHash, SaltString},
};
use ed25519_dalek::{
    SigningKey,
    pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey},
};
use rand::rngs::OsRng;
use std::{path::Path, sync::Arc};
use tokio::sync::Semaphore;
#[derive(Clone)]
pub struct Crypto {
    pub encoding: Arc<jsonwebtoken::EncodingKey>,
    pub decoding: Arc<jsonwebtoken::DecodingKey>,
    hashing: Arc<Semaphore>,
}
impl Crypto {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
        let key = if path.exists() {
            let m = std::fs::symlink_metadata(path)?;
            anyhow::ensure!(
                m.is_file()
                    && m.permissions().mode() & 0o077 == 0
                    && m.uid() == std::fs::metadata("/proc/self")?.uid(),
                "JWT key must be a regular private file (0600)"
            );
            SigningKey::from_pkcs8_pem(&std::fs::read_to_string(path)?)?
        } else {
            let key = SigningKey::generate(&mut OsRng);
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)?;
            use std::io::Write;
            f.write_all(key.to_pkcs8_pem(Default::default())?.as_bytes())?;
            f.sync_all()?;
            key
        };
        Ok(Self {
            encoding: Arc::new(jsonwebtoken::EncodingKey::from_ed_pem(
                key.to_pkcs8_pem(Default::default())?.as_bytes(),
            )?),
            decoding: Arc::new(jsonwebtoken::DecodingKey::from_ed_pem(
                key.verifying_key()
                    .to_public_key_pem(Default::default())?
                    .as_bytes(),
            )?),
            // Two lanes: one very slow Argon2 verify must not answer
            // concurrent legitimate logins with "busy" (a trivial flood of
            // wrong-password attempts pins the single permit today). The
            // semaphore still bounds concurrent hashing CPU.
            hashing: Arc::new(Semaphore::new(2)),
        })
    }
    pub async fn hash(&self, password: String) -> anyhow::Result<String> {
        self.password(password, None).await.map(|v| v.0)
    }
    pub async fn verify(&self, password: String, hash: String) -> anyhow::Result<bool> {
        self.password(password, Some(hash)).await.map(|v| v.1)
    }
    async fn password(
        &self,
        password: String,
        hash: Option<String>,
    ) -> anyhow::Result<(String, bool)> {
        anyhow::ensure!(password.len() <= 1024, "password too long");
        // A short bounded wait instead of try-acquire: a concurrent login is
        // served seconds later rather than refused as unavailable.
        let permit = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            self.hashing.clone().acquire_owned(),
        )
        .await
        .map_err(|_| anyhow::anyhow!("password hashing busy"))?
        .map_err(|_| anyhow::anyhow!("password hashing stopped"))?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            match hash {
                Some(hash) => Ok((
                    String::new(),
                    Argon2::default()
                        .verify_password(
                            password.as_bytes(),
                            &PasswordHash::new(&hash)
                                .map_err(|_| anyhow::anyhow!("invalid password hash"))?,
                        )
                        .is_ok(),
                )),
                None => Ok((
                    Argon2::default()
                        .hash_password(password.as_bytes(), &SaltString::generate(&mut OsRng))
                        .map_err(|_| anyhow::anyhow!("password hashing failed"))?
                        .to_string(),
                    true,
                )),
            }
        })
        .await?
    }
}

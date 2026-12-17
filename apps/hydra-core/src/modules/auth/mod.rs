mod http;
use crate::{
    infrastructure::{crypto::Crypto, db::Database},
    modules::audit::{self, Actor},
};
pub use http::{AuthError, Authenticated, IdentityApi, router};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use utoipa::ToSchema;
#[derive(Clone)]
pub struct AuthState {
    pub db: Database,
    pub crypto: Crypto,
    /// Per-account login failure budget; successes never consume it.
    budget: std::sync::Arc<std::sync::Mutex<LoginBudget>>,
}
impl AuthState {
    pub fn new(db: Database, crypto: Crypto) -> Self {
        Self {
            db,
            crypto,
            budget: Default::default(),
        }
    }
}

/// Failures before a per-account login budget refusal for one window.
const LOGIN_BUDGET_ATTEMPTS: u32 = 20;
/// Window length of the per-account login failure budget.
const LOGIN_BUDGET_WINDOW_SECS: i64 = 60;
/// Bounded number of tracked account names; oldest tracked names are evicted
/// first so the map cannot grow without bound.
const LOGIN_BUDGET_ACCOUNTS: usize = 4096;

/// Login failure budget keyed by account name. Only failed attempts count, so
/// successful logins never lock an account and one account's failures never
/// consume another account's budget.
#[derive(Default)]
struct LoginBudget {
    entries: std::collections::HashMap<String, (i64, u32)>,
    order: std::collections::VecDeque<String>,
}
impl LoginBudget {
    fn fresh(at: i64, entry: (i64, u32)) -> Option<(i64, u32)> {
        if at - entry.0 >= LOGIN_BUDGET_WINDOW_SECS {
            Some((at, 0))
        } else {
            None
        }
    }
    /// Whether another failed attempt is allowed for `username`. Does not
    /// create an entry for accounts that only ever log in successfully.
    fn allows(&mut self, username: &str, at: i64) -> bool {
        let reset = self
            .entries
            .get_mut(username)
            .and_then(|entry| Self::fresh(at, *entry));
        if let Some(fresh) = reset {
            self.entries.insert(username.to_owned(), fresh);
        }
        self.entries
            .get(username)
            .is_none_or(|(_, count)| *count < LOGIN_BUDGET_ATTEMPTS)
    }
    fn record_failure(&mut self, username: &str, at: i64) {
        let name = username.to_owned();
        match self.entries.entry(name.clone()) {
            std::collections::hash_map::Entry::Vacant(slot) => {
                slot.insert((at, 1));
                self.order.push_back(name);
            }
            std::collections::hash_map::Entry::Occupied(mut slot) => {
                let entry = slot.get_mut();
                if let Some(fresh) = Self::fresh(at, *entry) {
                    *entry = fresh;
                }
                entry.1 += 1;
            }
        }
        while self.entries.len() > LOGIN_BUDGET_ACCOUNTS {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.entries.remove(&oldest);
        }
    }
}

/// Why a login could not complete.
///
/// [`LoginError::RateLimited`] is a distinct outcome: it must be reported as
/// its own status so an exhausted failure budget is never confused with an
/// invalid credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginError {
    InvalidCredentials,
    RateLimited,
    Unavailable,
}
impl std::fmt::Display for LoginError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidCredentials => "invalid credentials",
            Self::RateLimited => "login rate limit",
            Self::Unavailable => "authentication temporarily unavailable",
        })
    }
}
impl std::error::Error for LoginError {}

/// A real Argon2id hash with the same cost parameters as [`Crypto::hash`]
/// output. Unknown usernames verify against it so absence is not observable
/// through timing.
const DUMMY_PASSWORD_HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$ixKvTQMr7wnLserSaWg29g$4oVFBTf2NAHEhv6FA1Go9VIRDFlsmNJfi980QbMhsgY";
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct Claims {
    pub sub: String,
    pub sid: String,
    pub jti: String,
    pub kind: String,
    pub iat: i64,
    pub exp: i64,
    pub nbf: i64,
    pub iss: String,
    pub aud: String,
}
#[derive(Serialize, ToSchema)]
pub struct TokenResponse {
    pub access_token: String,
    pub expires_in: u32,
    pub csrf_token: String,
}
pub struct Tokens {
    pub response: TokenResponse,
    pub refresh: String,
    pub deadline: i64,
}
/// Why an access token could not be turned into an actor.
///
/// Authentication has exactly two failure classes and they must never be
/// conflated: a credential that is not valid is [`AuthFailure::Unauthenticated`],
/// while a session store that cannot answer is [`AuthFailure::Unavailable`].
/// Reporting storage pressure as a 401 makes clients discard a valid session
/// and pollutes operator-facing auth-failure signals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthFailure {
    Unauthenticated,
    Unavailable,
}
impl std::fmt::Display for AuthFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unauthenticated => "authentication failed",
            Self::Unavailable => "authentication temporarily unavailable",
        })
    }
}
impl std::error::Error for AuthFailure {}
pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
fn digest(token: &str) -> String {
    format!("{:x}", Sha256::digest(token.as_bytes()))
}
impl AuthState {
    fn issue(&self, user: String, sid: String, at: i64, deadline: i64) -> anyhow::Result<Tokens> {
        let claims = Claims {
            sub: user,
            sid,
            jti: uuid::Uuid::new_v4().to_string(),
            kind: "refresh".into(),
            iat: at,
            exp: deadline,
            nbf: at,
            iss: "hydra-core".into(),
            aud: "hydra-web".into(),
        };
        let refresh = jsonwebtoken::encode(
            &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::EdDSA),
            &claims,
            &self.crypto.encoding,
        )?;
        let access = Claims {
            kind: "access".into(),
            exp: at + 60,
            jti: uuid::Uuid::new_v4().to_string(),
            ..claims
        };
        Ok(Tokens {
            response: TokenResponse {
                access_token: jsonwebtoken::encode(
                    &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::EdDSA),
                    &access,
                    &self.crypto.encoding,
                )?,
                expires_in: 60,
                csrf_token: uuid::Uuid::new_v4().to_string(),
            },
            refresh,
            deadline,
        })
    }
    pub fn decode_at(&self, token: &str, kind: &str, at: i64) -> anyhow::Result<Claims> {
        let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::EdDSA);
        validation.validate_exp = false;
        validation.set_issuer(&["hydra-core"]);
        validation.set_audience(&["hydra-web"]);
        validation.leeway = 0;
        let c = jsonwebtoken::decode::<Claims>(token, &self.crypto.decoding, &validation)?.claims;
        anyhow::ensure!(
            c.kind == kind && c.exp > at && c.iat <= at && c.nbf <= at,
            "expired or invalid token"
        );
        Ok(c)
    }
    pub async fn authenticate(&self, token: &str) -> Result<Actor, AuthFailure> {
        let c = self
            .decode_at(token, "access", now())
            .map_err(|_| AuthFailure::Unauthenticated)?;
        self.active(c.clone(), now()).await?;
        Ok(Actor::user(c.sub))
    }
    async fn active(&self, claims: Claims, at: i64) -> Result<(), AuthFailure> {
        // The token is already cryptographically valid here; only the session
        // lookup remains. A database error is not evidence that the token is
        // invalid, so it is classified as unavailability and the caller may
        // answer 503 without ever claiming the credential failed.
        let active = self
            .db
            .run(move |c| {
                Ok(c.query_row(
                    "SELECT EXISTS(SELECT 1 FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.id=?1 AND s.user_id=?2 AND s.revoked=0 AND s.expires_at>?3 AND u.active=1)",
                    params![claims.sid, claims.sub, at],
                    |r| r.get::<_, bool>(0),
                )?)
            })
            .await
            .map_err(|_| AuthFailure::Unavailable)?;
        if active {
            Ok(())
        } else {
            Err(AuthFailure::Unauthenticated)
        }
    }
    pub async fn login(
        &self,
        username: String,
        password: String,
        request_id: String,
    ) -> Result<Tokens, LoginError> {
        {
            let mut budget = self.budget.lock().map_err(|_| LoginError::Unavailable)?;
            if !budget.allows(&username, now()) {
                return Err(LoginError::RateLimited);
            }
        }
        if username.len() > 64 || password.len() > 1024 {
            return Err(LoginError::InvalidCredentials);
        }
        let lookup = username.clone();
        let user = self
            .db
            .run(move |c| {
                Ok(c.query_row(
                    "SELECT id,password_hash FROM users WHERE username=?1 AND active=1",
                    [lookup],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
                )
                .optional()?)
            })
            .await
            .map_err(|_| LoginError::Unavailable)?;
        let (id, hash) = match user {
            Some(user) => user,
            None => {
                // Equal-cost work: an unknown username must be indistinguishable
                // from a wrong password by timing.
                let matched = self
                    .crypto
                    .verify(password, DUMMY_PASSWORD_HASH.to_string())
                    .await
                    .map_err(|_| LoginError::Unavailable)?;
                let _ = matched;
                self.record_login_failure(&username, "unknown_login", None, &request_id)
                    .await?;
                return Err(LoginError::InvalidCredentials);
            }
        };
        if !self
            .crypto
            .verify(password, hash)
            .await
            .map_err(|_| LoginError::Unavailable)?
        {
            self.record_login_failure(&username, "auth.login", Some(id.clone()), &request_id)
                .await?;
            return Err(LoginError::InvalidCredentials);
        }
        let at = now();
        let sid = uuid::Uuid::new_v4().to_string();
        let tokens = self
            .issue(id.clone(), sid.clone(), at, at + 36000)
            .map_err(|_| LoginError::Unavailable)?;
        let hash = digest(&tokens.refresh);
        self.db.run(move|c|{let tx=c.transaction()?;prune_expired(&tx,at)?;let n:i64=tx.query_row("SELECT count(*) FROM sessions",[],|r|r.get(0))?;anyhow::ensure!(n<10000,"session quota exhausted");tx.execute("INSERT INTO sessions(id,user_id,expires_at) SELECT ?1,id,?3 FROM users WHERE id=?2 AND active=1",params![sid,id,at+36000])?;tx.execute("INSERT INTO refresh_tokens VALUES(?1,?2,0)",params![hash,sid])?;audit::append(&tx,&Actor::user(id),"auth.login",&sid,&request_id,true,at)?;tx.commit()?;Ok(())}).await.map_err(|_| LoginError::Unavailable)?;
        Ok(tokens)
    }

    /// Audit a failed login and consume one slot of that account's failure
    /// budget. Provenance comes from the server-side lookup, never from the
    /// request body beyond the looked-up account name.
    async fn record_login_failure(
        &self,
        username: &str,
        action: &str,
        user_id: Option<String>,
        request_id: &str,
    ) -> Result<(), LoginError> {
        let actor = match user_id {
            Some(id) => Actor::user(id),
            None => Actor {
                kind: "system".into(),
                id: "unknown_login".into(),
            },
        };
        let action = action.to_owned();
        let request_id = request_id.to_owned();
        let username = username.to_owned();
        self.db
            .run(move |c| {
                let tx = c.transaction()?;
                audit::append(&tx, &actor, &action, "session", &request_id, false, now())?;
                tx.commit()?;
                Ok(())
            })
            .await
            .map_err(|_| LoginError::Unavailable)?;
        if let Ok(mut budget) = self.budget.lock() {
            budget.record_failure(&username, now());
        }
        Ok(())
    }
    pub async fn refresh(&self, token: String, request_id: String) -> anyhow::Result<Tokens> {
        let at = now();
        let c = self.decode_at(&token, "refresh", at)?;
        self.active(c.clone(), at).await?;
        let tokens = self.issue(c.sub.clone(), c.sid.clone(), at, c.exp)?;
        let old = digest(&token);
        let new = digest(&tokens.refresh);
        let valid=self.db.run(move|db|{let tx=db.transaction()?;prune_expired(&tx,at)?;let active:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.id=?1 AND s.user_id=?2 AND s.revoked=0 AND s.expires_at>?3 AND u.active=1)",params![c.sid,c.sub,at],|r|r.get(0))?;anyhow::ensure!(active,"session revoked");let consumed=tx.query_row("SELECT consumed FROM refresh_tokens WHERE digest=?1 AND session_id=?2",params![old,c.sid],|r|r.get::<_,bool>(0)).optional()?;if consumed!=Some(false){tx.execute("UPDATE sessions SET revoked=1 WHERE id=?1",[&c.sid])?;audit::append(&tx,&Actor::user(c.sub),"auth.refresh_reuse",&c.sid,&request_id,false,at)?;tx.commit()?;return Ok(false)}let count:i64=tx.query_row("SELECT count(*) FROM refresh_tokens",[],|r|r.get(0))?;anyhow::ensure!(count<100000,"refresh quota exhausted");tx.execute("UPDATE refresh_tokens SET consumed=1 WHERE digest=?1",[old])?;tx.execute("INSERT INTO refresh_tokens VALUES(?1,?2,0)",params![new,c.sid])?;audit::append(&tx,&Actor::user(c.sub),"auth.refresh",&c.sid,&request_id,true,at)?;tx.commit()?;Ok(true)}).await?;
        anyhow::ensure!(valid, "refresh reuse detected");
        Ok(tokens)
    }
    pub async fn logout(&self, token: String, request_id: String) -> Result<(), AuthFailure> {
        let c = self
            .decode_at(&token, "refresh", now())
            .map_err(|_| AuthFailure::Unauthenticated)?;
        self.db
            .run(move |db| {
                let tx = db.transaction()?;
                tx.execute("UPDATE sessions SET revoked=1 WHERE id=?1", [&c.sid])?;
                audit::append(
                    &tx,
                    &Actor::user(c.sub),
                    "auth.logout",
                    &c.sid,
                    &request_id,
                    true,
                    now(),
                )?;
                tx.commit()?;
                Ok(())
            })
            .await
            .map_err(|_| AuthFailure::Unavailable)
    }
}

// Retain all consumed token digests until the session's absolute deadline so
// replay detection survives rotation and restart. Expired history is disposable.
fn prune_expired(tx: &rusqlite::Transaction<'_>, at: i64) -> anyhow::Result<()> {
    tx.execute("DELETE FROM refresh_tokens WHERE session_id IN (SELECT id FROM sessions WHERE expires_at<=?1)", [at])?;
    tx.execute("DELETE FROM sessions WHERE expires_at<=?1", [at])?;
    Ok(())
}

#[cfg(test)]
mod tests;

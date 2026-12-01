//! Two-factor sign-in: each user's TOTP secret (sealed), their recovery
//! codes (hashed) and the sign-ins waiting for a code.

use crate::{db_err, Store};
use fleetops_core::{Error, Result};

/// A user's authenticator secret.
pub struct Totp {
    pub secret: Vec<u8>,
    /// False while the user is still setting it up.
    pub enabled: bool,
}

/// A sign-in whose password was right, waiting for its code.
pub struct LoginChallenge {
    pub user_id: i64,
    /// The session lifetime the password step granted.
    pub lifetime_secs: i64,
    pub attempts: i64,
}

fn aad(user_id: i64) -> Vec<u8> {
    format!("totp:{user_id}").into_bytes()
}

impl Store {
    pub async fn totp(&self, user_id: i64) -> Result<Option<Totp>> {
        let row: Option<(String, Option<i64>)> =
            sqlx::query_as("SELECT secret, enabled_at FROM user_totp WHERE user_id = ?")
                .bind(user_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(db_err)?;
        let Some((sealed, enabled_at)) = row else {
            return Ok(None);
        };
        let secret = self.secrets.open(&aad(user_id), &sealed).map_err(|_| {
            Error::Internal(
                "the two-factor secret can't be decrypted; an admin can reset it".into(),
            )
        })?;
        Ok(Some(Totp {
            secret,
            enabled: enabled_at.is_some(),
        }))
    }

    pub async fn totp_enabled(&self, user_id: i64) -> Result<bool> {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM user_totp WHERE user_id = ? AND enabled_at IS NOT NULL)",
        )
        .bind(user_id)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)
    }

    /// Starts (or restarts) setting up an authenticator. Refused once one
    /// is on: turning it off comes first.
    pub async fn set_pending_totp(&self, user_id: i64, secret: &[u8], now: i64) -> Result<()> {
        let sealed = self.secrets.seal(&aad(user_id), secret);
        let res = sqlx::query(
            "INSERT INTO user_totp (user_id, secret, created_at) VALUES (?1, ?2, ?3)
             ON CONFLICT (user_id) DO UPDATE
               SET secret = ?2, created_at = ?3, last_step = 0
               WHERE enabled_at IS NULL",
        )
        .bind(user_id)
        .bind(sealed)
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        if res.rows_affected() == 0 {
            return Err(Error::Conflict("two-factor sign-in is already on".into()));
        }
        Ok(())
    }

    /// Turns the pending authenticator on, with `step` already used and a
    /// fresh set of recovery codes.
    pub async fn enable_totp(
        &self,
        user_id: i64,
        step: i64,
        code_hashes: &[String],
        now: i64,
    ) -> Result<()> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let res = sqlx::query(
            "UPDATE user_totp SET enabled_at = ?, last_step = ?
             WHERE user_id = ? AND enabled_at IS NULL",
        )
        .bind(now)
        .bind(step)
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        if res.rows_affected() == 0 {
            return Err(Error::Conflict(
                "start setting up two-factor sign-in first".into(),
            ));
        }
        replace_codes(&mut tx, user_id, code_hashes).await?;
        tx.commit().await.map_err(db_err)
    }

    /// Records `step` as used; false if it (or a later one) already was,
    /// so a code can't be replayed.
    pub async fn use_totp_step(&self, user_id: i64, step: i64) -> Result<bool> {
        let res = sqlx::query(
            "UPDATE user_totp SET last_step = ?1
             WHERE user_id = ?2 AND enabled_at IS NOT NULL AND last_step < ?1",
        )
        .bind(step)
        .bind(user_id)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(res.rows_affected() == 1)
    }

    /// Uses one recovery code; false if it isn't one of the user's unused codes.
    pub async fn use_recovery_code(&self, user_id: i64, code_hash: &str, now: i64) -> Result<bool> {
        let res = sqlx::query(
            "UPDATE user_recovery_codes SET used_at = ?
             WHERE id = (SELECT id FROM user_recovery_codes
                         WHERE user_id = ? AND code_hash = ? AND used_at IS NULL LIMIT 1)",
        )
        .bind(now)
        .bind(user_id)
        .bind(code_hash)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(res.rows_affected() == 1)
    }

    pub async fn recovery_codes_left(&self, user_id: i64) -> Result<i64> {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM user_recovery_codes WHERE user_id = ? AND used_at IS NULL",
        )
        .bind(user_id)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)
    }

    pub async fn replace_recovery_codes(&self, user_id: i64, code_hashes: &[String]) -> Result<()> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        replace_codes(&mut tx, user_id, code_hashes).await?;
        tx.commit().await.map_err(db_err)
    }

    /// Turns two-factor sign-in off; false if it wasn't set up at all.
    pub async fn delete_totp(&self, user_id: i64) -> Result<bool> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let res = sqlx::query("DELETE FROM user_totp WHERE user_id = ?")
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        for table in ["user_recovery_codes", "login_challenges"] {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "DELETE FROM {table} WHERE user_id = ?"
            )))
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(res.rows_affected() == 1)
    }

    /// Stores a sign-in waiting for its code, clearing out expired ones.
    pub async fn create_login_challenge(
        &self,
        token_hash: &str,
        user_id: i64,
        lifetime_secs: i64,
        expires_at: i64,
        now: i64,
    ) -> Result<()> {
        sqlx::query("DELETE FROM login_challenges WHERE expires_at <= ?")
            .bind(now)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        sqlx::query(
            "INSERT INTO login_challenges (token_hash, user_id, lifetime_secs, expires_at)
             VALUES (?, ?, ?, ?)",
        )
        .bind(token_hash)
        .bind(user_id)
        .bind(lifetime_secs)
        .bind(expires_at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    /// Counts one attempt at an unexpired challenge and returns it.
    pub async fn attempt_login_challenge(
        &self,
        token_hash: &str,
        now: i64,
    ) -> Result<Option<LoginChallenge>> {
        let row: Option<(i64, i64, i64)> = sqlx::query_as(
            "UPDATE login_challenges SET attempts = attempts + 1
             WHERE token_hash = ? AND expires_at > ?
             RETURNING user_id, lifetime_secs, attempts",
        )
        .bind(token_hash)
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(
            row.map(|(user_id, lifetime_secs, attempts)| LoginChallenge {
                user_id,
                lifetime_secs,
                attempts,
            }),
        )
    }

    pub async fn delete_login_challenge(&self, token_hash: &str) -> Result<()> {
        sqlx::query("DELETE FROM login_challenges WHERE token_hash = ?")
            .bind(token_hash)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(())
    }
}

async fn replace_codes(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    user_id: i64,
    code_hashes: &[String],
) -> Result<()> {
    sqlx::query("DELETE FROM user_recovery_codes WHERE user_id = ?")
        .bind(user_id)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
    for h in code_hashes {
        sqlx::query("INSERT INTO user_recovery_codes (user_id, code_hash) VALUES (?, ?)")
            .bind(user_id)
            .bind(h)
            .execute(&mut **tx)
            .await
            .map_err(db_err)?;
    }
    Ok(())
}

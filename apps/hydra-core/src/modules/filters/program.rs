//! Core's desired Python source. Never embed source in a rule, list or audit event.
use crate::modules::{
    audit::{self, Actor},
    auth::now,
    services::{self, Conflict, Control},
};
use anyhow::ensure;
use rusqlite::{OptionalExtension, Transaction, params};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

#[derive(serde::Serialize, utoipa::ToSchema)]
pub struct Program {
    pub source: String,
    pub sha256: String,
    pub updated_by: String,
    pub updated_at: i64,
}

pub fn validate(source: &str) -> anyhow::Result<()> {
    ensure!(
        (1..=65536).contains(&source.len()),
        "Program must contain 1–65536 UTF-8 bytes"
    );
    Ok(())
}

pub async fn get(c: &Control, actor: Actor, id: String) -> anyhow::Result<Option<Program>> {
    c.db.run(move|db|{
        let tx=db.transaction()?;
        let row=tx.query_row("SELECT source,sha256,updated_by,updated_at FROM python_programs WHERE filter_id=?1",[&id],|r|Ok(Program{source:r.get(0)?,sha256:r.get(1)?,updated_by:r.get(2)?,updated_at:r.get(3)?})).optional()?;
        audit::append(&tx,&actor,"filter.program.read",&id,&audit::request_id(),row.is_some(),now())?;
        tx.commit()?;
        Ok(row)
    }).await
}

pub fn clear(tx: &Transaction<'_>, id: &str, actor: &Actor, request: &str) -> anyhow::Result<()> {
    if tx.execute("DELETE FROM python_programs WHERE filter_id=?1", [id])? > 0 {
        audit::append(tx, actor, "filter.program.remove", id, request, true, now())?;
    }
    Ok(())
}

pub async fn change(
    c: &Control,
    actor: Actor,
    id: String,
    source: Option<String>,
    expected: Option<String>,
    request: String,
) -> anyhow::Result<String> {
    c.db.run(move|db|{
        let tx=db.transaction()?;
        let snapshot=services::load(&tx)?;
        ensure!(snapshot.rules.rules.iter().any(|r|r.id==id && r.filter_type==hydra_domain::FilterType::Python),"Python filter required");
        let old:Option<String>=tx.query_row("SELECT sha256 FROM python_programs WHERE filter_id=?1",[&id],|r|r.get(0)).optional()?;
        if expected.as_ref().is_some_and(|s|s!=old.as_deref().unwrap_or_default()){return Err(Conflict.into())}
        let mut digest=String::new();
        if let Some(source)=source{
            validate(&source)?;
            ensure!(old.is_some() || tx.query_row("SELECT count(*) FROM python_programs",[],|r|r.get::<_,i64>(0))?<16,"Python program limit reached (16)");
            digest=format!("{:x}",Sha256::digest(&source));
            let time=now();
            tx.execute("INSERT INTO python_programs(filter_id,source,sha256,created_by,updated_by,created_at,updated_at)
                VALUES(?1,?2,?3,?4,?4,?5,?5) ON CONFLICT(filter_id) DO UPDATE SET
                source=excluded.source,sha256=excluded.sha256,updated_by=excluded.updated_by,updated_at=excluded.updated_at",
                params![id,source,digest,actor.id,time])?;
            audit::append_change(&tx,&actor,"filter.program.store",&id,&request,true,time,&serde_json::json!({"sha256":digest,"bytes":source.len()}))?;
        }else{
            clear(&tx,&id,&actor,&request)?;
        }
        tx.commit()?;
        Ok(digest)
    }).await
}

pub async fn inventory(c: &Control) -> anyhow::Result<HashMap<String, String>> {
    c.db.run(|db| {
        let mut q = db.prepare("SELECT filter_id,sha256 FROM python_programs LIMIT 17")?;
        let rows = q
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<HashMap<_, _>>>()?;
        ensure!(rows.len() <= 16, "Python program inventory exceeds limit");
        Ok(rows)
    })
    .await
}
pub async fn source_for_sync(c: &Control, id: String, digest: String) -> anyhow::Result<String> {
    c.db.run(move |db| {
        Ok(db.query_row(
            "SELECT source FROM python_programs WHERE filter_id=?1 AND sha256=?2",
            params![id, digest],
            |r| r.get(0),
        )?)
    })
    .await
}

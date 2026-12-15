//! Duet -> Orca proposals. A proposal is inert data until the owner approves it locally.
//!
//! This module can only *record* and *read* proposals. Nothing in this library
//! launches anything: execution lives in the `orca-bridge-ctl` binary.

use rusqlite::{params, Connection, OptionalExtension, Row, TransactionBehavior};
use sha2::{Digest, Sha256};

use crate::{
    config::{self, MAX_BODY, MAX_PENDING, MAX_TITLE, PROPOSAL_TTL_DAYS},
    redact::{inline, strip_controls},
};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS proposals(
  id TEXT PRIMARY KEY,
  idem TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL,
  body TEXT NOT NULL,
  project TEXT,
  source TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK(status IN ('pending','approved','executed','failed','rejected','expired')),
  created REAL NOT NULL,
  decided REAL,
  result TEXT
);";

#[derive(Debug, Clone)]
pub struct Proposal {
    pub id: String,
    pub title: String,
    pub body: String,
    pub project: Option<String>,
    pub source: String,
    pub status: String,
    pub created: f64,
    pub result: Option<String>,
}

#[derive(Debug)]
pub enum ProposeError {
    Invalid(&'static str),
    Full,
    Db(anyhow::Error),
}

impl<E: Into<anyhow::Error>> From<E> for ProposeError {
    fn from(e: E) -> Self {
        ProposeError::Db(e.into())
    }
}

pub fn db() -> anyhow::Result<Connection> {
    crate::store::open(&config::queue_db(), SCHEMA, true)
}

const COLS: &str = "id, title, body, project, source, status, created, result";

fn row(r: &Row) -> rusqlite::Result<Proposal> {
    Ok(Proposal {
        id: r.get(0)?,
        title: r.get(1)?,
        body: r.get(2)?,
        project: r.get(3)?,
        source: r.get(4)?,
        status: r.get(5)?,
        created: r.get(6)?,
        result: r.get(7)?,
    })
}

/// Text as it is stored, shown and handed to an agent: no control or invisible
/// characters, no box-drawing characters (they are the gutter of the approval
/// screen), and no runs of blank lines that could push text out of sight.
pub fn tidy_body(s: &str) -> String {
    let clean: String = strip_controls(s, true)
        .chars()
        .map(|c| match c {
            '\u{2500}'..='\u{259F}' | '\u{FFE8}' | '\u{FF5C}' | '\u{00A6}' | '\u{01C0}' | '\u{2223}' | '\u{23B8}' | '\u{23B9}'
            | '\u{23D0}' | '\u{2758}'..='\u{275A}' | '\u{FE31}' | '\u{FE32}' | '\u{1FB70}'..='\u{1FB75}' => '|',
            c => c,
        })
        .collect();
    // Right-to-left scripts can make a terminal lay a row out in reverse, so
    // they are shown, stored and sent as visible escapes instead.
    let rtl = |c: char| matches!(c as u32, 0x0590..=0x08FF | 0xFB1D..=0xFDFF | 0xFE70..=0xFEFF | 0x10800..=0x10FFF | 0x1E800..=0x1EFFF);
    let clean: String = clean.chars().map(|c| if rtl(c) { format!("\\u{{{:04X}}}", c as u32) } else { c.to_string() }).collect();
    let mut out: Vec<&str> = Vec::new();
    // A long run of spaces inside a line would bury the rest behind blank-looking rows.
    let squeezed: Vec<String> = clean
        .lines()
        .map(|l| {
            let indent: String = l.chars().take_while(|c| *c == ' ').take(40).collect();
            let (mut rest, mut run) = (String::new(), 0);
            for ch in l.trim_start_matches(' ').chars() {
                run = if ch == ' ' { run + 1 } else { 0 };
                if run <= 4 {
                    rest.push(ch);
                }
            }
            format!("{indent}{rest}")
        })
        .collect();
    for l in squeezed.iter().map(|l| l.trim_end()) {
        if l.trim().is_empty() && out.last().is_none_or(|p| p.trim().is_empty()) {
            continue;
        }
        out.push(l);
    }
    out.join("\n").trim().to_string()
}

/// One printable line.
pub fn tidy_line(s: &str) -> String {
    norm(&tidy_body(&strip_controls(s, false)))
}

fn norm(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn cut(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// Record a proposal. The same key (or the same content) twice returns the first one.
pub fn propose(
    title: &str,
    body: &str,
    project: Option<&str>,
    idempotency_key: Option<&str>,
    source: &str,
) -> Result<(Proposal, bool), ProposeError> {
    // Stored text is what a human later reads on a terminal and what an agent
    // may receive as a prompt: no control, bidi or invisible characters.
    let title = cut(&tidy_line(title), MAX_TITLE);
    let body = tidy_body(&cut(&tidy_body(body), MAX_BODY));
    let project = project.map(|p| cut(&tidy_line(p), 80)).filter(|p| !p.is_empty());
    if title.is_empty() || body.is_empty() {
        return Err(ProposeError::Invalid("title y details son obligatorios"));
    }
    let basis = match idempotency_key.map(norm).filter(|k| !k.is_empty()) {
        Some(k) => format!("key\0{k}"),
        None => format!("content\0{title}\0{}\0{}", norm(&body), project.clone().unwrap_or_default()),
    };
    let idem = hex::encode(Sha256::digest(basis.as_bytes()));
    let now = config::now_secs();

    let mut c = db()?;
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    expire(&tx)?;
    let existing =
        tx.query_row(&format!("SELECT {COLS} FROM proposals WHERE idem=?1"), [&idem], row).optional()?;
    if let Some(p) = existing {
        tx.commit()?;
        return Ok((p, true));
    }
    let pending: i64 = tx.query_row("SELECT count(*) FROM proposals WHERE status='pending'", [], |r| r.get(0))?;
    if pending >= MAX_PENDING {
        return Err(ProposeError::Full);
    }
    let id = format!("p_{}", &uuid::Uuid::new_v4().simple().to_string()[..10]);
    tx.execute(
        "INSERT INTO proposals(id, idem, title, body, project, source, created) VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![id, idem, title, body, project, cut(source, 40), now],
    )?;
    let p = tx.query_row(&format!("SELECT {COLS} FROM proposals WHERE id=?1"), [&id], row)?;
    tx.commit()?;
    Ok((p, false))
}

/// Pending proposals nobody decided in time stop being approvable.
pub fn expire(c: &Connection) -> rusqlite::Result<usize> {
    let now = config::now_secs();
    c.execute(
        "UPDATE proposals SET status='expired', decided=?1 WHERE status='pending' AND created < ?2",
        params![now, now - PROPOSAL_TTL_DAYS * 86_400.0],
    )
}

pub fn listing(status: Option<&str>, limit: i64) -> anyhow::Result<Vec<Proposal>> {
    let c = db()?;
    expire(&c)?;
    let mut st = c.prepare(&format!(
        "SELECT {COLS} FROM proposals WHERE (?1 IS NULL OR status=?1) ORDER BY created DESC LIMIT ?2"
    ))?;
    let v = st.query_map(params![status, limit], row)?.collect::<Result<_, _>>()?;
    Ok(v)
}

pub fn get(c: &Connection, id: &str) -> anyhow::Result<Option<Proposal>> {
    Ok(c.query_row(&format!("SELECT {COLS} FROM proposals WHERE id=?1"), [id], row).optional()?)
}

pub fn when(secs: f64) -> String {
    chrono::DateTime::from_timestamp(secs as i64, 0)
        .map(|t| t.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M").to_string())
        .unwrap_or_default()
}

/// What the cloud side may see about a proposal: its status, never execution output.
pub fn public_view(p: &Proposal) -> String {
    let project = p.project.as_ref().map(|x| format!(" · {}", inline(&tidy_line(x), 80))).unwrap_or_default();
    format!("{} · {} · {} · {}{}", inline(&p.id, 20), inline(&p.status, 20), when(p.created), inline(&tidy_line(&p.title), 100), project)
}

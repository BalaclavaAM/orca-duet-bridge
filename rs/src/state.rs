//! Current state: ask Orca, boil ~100 KB down to what an assistant needs.
//!
//! Falls back to the last snapshot on disk when Orca does not answer (app
//! closed, distro just woke up), flagged as stale so the reader knows.

use std::{
    time::Duration,
    collections::BTreeSet,
    fs,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Instant,
};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{config, redact::inline};

const ATTENTION: &[&str] =
    &["waiting", "blocked", "needs-input", "needs_input", "permission", "question", "error", "failed"];
const WORKING: &[&str] = &["working", "running", "thinking", "busy", "tool"];
pub const NO_STATE: &str = "Orca no responde y todavía no hay ninguna foto guardada del estado.";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Agent {
    pub agent: String,
    pub state: String,
    pub topic: String,
    pub last_message: String,
    pub updated_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pr {
    pub number: i64,
    pub state: String,
    pub title: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Workspace {
    pub project: String,
    pub name: String,
    pub branch: String,
    pub main: bool,
    pub pr: Option<Pr>,
    pub status: String,
    pub unread: bool,
    pub needs_attention: bool,
    pub working: bool,
    pub last_ms: i64,
    pub agents: Vec<Agent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub generated: f64,
    #[serde(default)]
    pub live: bool,
    #[serde(default)]
    pub reason: String,
    pub workspaces: Vec<Workspace>,
}

/// Non-zero when a background task refreshes the cache on its own schedule
/// (the relay agent): readers then accept a copy up to this many seconds old
/// instead of paying for an Orca call on every request.
static KEEP_WARM: AtomicU64 = AtomicU64::new(0);

/// Refresh the state every `every` in the background, forever.
pub async fn keep_warm(every: Duration) {
    KEEP_WARM.store(every.as_secs() * 3 / 2, Ordering::Relaxed);
    let mut tick = tokio::time::interval(every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        collect(true).await;
    }
}

static CACHE: Mutex<Option<(Instant, Arc<Snapshot>)>> = Mutex::new(None);

fn s(v: &Value, key: &str) -> String {
    v.get(key).and_then(Value::as_str).unwrap_or("").to_string()
}

async fn orca_ps() -> Result<Value, String> {
    let fut = tokio::process::Command::new(config::orca_bin())
        .args(["worktree", "ps", "--limit", "500", "--json"])
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true)
        .output();
    let out = tokio::time::timeout(config::orca_timeout(), fut)
        .await
        .map_err(|_| "tiempo agotado".to_string())?
        .map_err(|e| format!("no se pudo ejecutar: {}", e.kind()))?;
    let v: Value = serde_json::from_slice(&out.stdout).map_err(|_| "respuesta ilegible".to_string())?;
    if v.get("ok").and_then(Value::as_bool) != Some(true) {
        return Err("respuesta con error".into());
    }
    Ok(v["result"].clone())
}

fn workspace(w: &Value) -> Workspace {
    let agents: Vec<Agent> = w["agents"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|a| {
                    let topic = if s(a, "conversationName").is_empty() { s(a, "taskTitle") } else { s(a, "conversationName") };
                    Agent {
                        agent: inline(&s(a, "agentType"), 30),
                        state: inline(&s(a, "state"), 30).to_lowercase(),
                        topic: inline(&topic, 100),
                        last_message: inline(&s(a, "lastAssistantMessage"), 220),
                        updated_ms: a["updatedAt"].as_i64().unwrap_or(0),
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    let pr = w.get("linkedPR").filter(|p| p.is_object()).map(|p| Pr {
        number: p["number"].as_i64().unwrap_or(0),
        state: inline(&s(p, "state"), 20),
        title: inline(&s(p, "title"), 120),
    });
    let unread = w["unread"].as_bool().unwrap_or(false);
    let name = if s(w, "displayName").is_empty() {
        s(w, "path").rsplit('/').next().unwrap_or("").to_string()
    } else {
        s(w, "displayName")
    };
    let last_ms = agents.iter().map(|a| a.updated_ms).chain([w["lastActivityAt"].as_i64().unwrap_or(0)]).max().unwrap_or(0);
    Workspace {
        project: inline(&s(w, "repo"), 80),
        name: inline(&name, 100),
        branch: match s(w, "branch").trim_start_matches("refs/heads/") {
            "" | "HEAD" => "HEAD suelto".to_string(),
            b => inline(b, 120),
        },
        main: w["isMainWorktree"].as_bool().unwrap_or(false),
        pr,
        status: inline(&s(w, "workspaceStatus"), 40),
        unread,
        needs_attention: unread || agents.iter().any(|a| ATTENTION.contains(&a.state.as_str())),
        working: agents.iter().any(|a| WORKING.contains(&a.state.as_str())),
        last_ms,
        agents,
    }
}

fn stale(reason: String) -> Option<Arc<Snapshot>> {
    let mut snap: Snapshot = serde_json::from_slice(&fs::read(config::snapshot_json()).ok()?).ok()?;
    snap.live = false;
    snap.reason = reason;
    Some(Arc::new(snap))
}

/// Fresh state from Orca (cached a few seconds), or the last snapshot if Orca is down.
pub async fn collect(force: bool) -> Option<Arc<Snapshot>> {
    if !force {
        let ttl = match KEEP_WARM.load(Ordering::Relaxed) {
            0 => config::state_cache(),
            secs => Duration::from_secs(secs),
        };
        if let Some((at, data)) = CACHE.lock().unwrap().as_ref() {
            if at.elapsed() < ttl {
                return Some(data.clone());
            }
        }
    }
    match orca_ps().await {
        Ok(raw) => {
            let mut ws: Vec<Workspace> = raw["worktrees"]
                .as_array()
                .map(|a| a.iter().filter(|w| w["isArchived"].as_bool() != Some(true)).map(workspace).collect())
                .unwrap_or_default();
            ws.sort_by_key(|w| std::cmp::Reverse(w.last_ms));
            let snap = Arc::new(Snapshot { generated: config::now_secs(), live: true, reason: String::new(), workspaces: ws });
            *CACHE.lock().unwrap() = Some((Instant::now(), snap.clone()));
            Some(snap)
        }
        Err(e) => stale(e),
    }
}

fn ago(ms: i64, now: f64) -> String {
    if ms <= 0 {
        return "sin actividad registrada".into();
    }
    let secs = (now - ms as f64 / 1000.0).max(0.0);
    if secs < 3600.0 {
        format!("hace {} min", (secs / 60.0) as i64)
    } else if secs < 172_800.0 {
        format!("hace {} h", (secs / 3600.0) as i64)
    } else {
        format!("hace {} d", (secs / 86_400.0) as i64)
    }
}

fn line(w: &Workspace, now: f64) -> String {
    let pr = w.pr.as_ref().map(|p| format!(" · PR #{} {}", p.number, p.state)).unwrap_or_default();
    let topic = w.agents.iter().find(|a| !a.topic.is_empty()).map(|a| format!(" · {}", a.topic)).unwrap_or_default();
    format!("- {} / {} [{}]{} · {}{}", w.project, w.name, w.branch, pr, ago(w.last_ms, now), topic)
}

/// What the owner is working on right now, in well under 4 KB.
pub fn now_summary(d: &Snapshot) -> String {
    let now = config::now_secs();
    let within = |w: &Workspace, hours: f64| w.last_ms > 0 && now - w.last_ms as f64 / 1000.0 < hours * 3600.0;
    let ws = &d.workspaces;
    let working: Vec<&Workspace> = ws.iter().filter(|w| w.working).collect();
    let attention: Vec<&Workspace> = ws.iter().filter(|w| w.needs_attention && !w.working).collect();
    let quiet = |w: &&Workspace| !w.working && !w.needs_attention;
    let today: Vec<&Workspace> = ws.iter().filter(quiet).filter(|w| within(w, 24.0)).collect();
    let week: Vec<&Workspace> = ws.iter().filter(quiet).filter(|w| within(w, 168.0) && !within(w, 24.0)).collect();
    let open: Vec<&Workspace> =
        ws.iter().filter(|w| w.pr.as_ref().is_some_and(|p| p.state.eq_ignore_ascii_case("open"))).collect();

    let mut out = vec![if d.live {
        "Estado de Orca (en vivo)".to_string()
    } else {
        format!(
            "Estado de Orca — ÚLTIMA FOTO, de hace {} min (el computador no responde ahora: {})",
            ((now - d.generated) / 60.0) as i64,
            d.reason
        )
    }];
    out.push(String::new());
    let waiting = format!("Esperan a {}", config::owner());
    for (title, items, cap) in [
        ("Agentes trabajando ahora", &working, 8usize),
        (waiting.as_str(), &attention, 8),
        ("Tocado en las últimas 24 h", &today, 10),
        ("Tocado esta semana", &week, 8),
        ("PRs abiertos", &open, 8),
    ] {
        if items.is_empty() {
            continue;
        }
        out.push(format!("{title} ({}):", items.len()));
        out.extend(items.iter().take(cap).map(|w| line(w, now)));
        if items.len() > cap {
            out.push(format!("  … y {} más", items.len() - cap));
        }
        out.push(String::new());
    }
    let projects: BTreeSet<&str> = ws.iter().map(|w| w.project.as_str()).collect();
    out.push(format!(
        "Total: {} workspaces en {} proyectos. Para el detalle de uno usa orca_workspace.",
        ws.len(),
        projects.len()
    ));
    out.join("\n")
}

fn detail_lines(w: &Workspace, now: f64) -> Vec<String> {
    let mut out = vec![line(w, now)[2..].to_string()];
    out.push(format!("  estado: {}{}", w.status, if w.unread { " · sin leer" } else { "" }));
    if let Some(p) = &w.pr {
        out.push(format!("  PR #{} ({}): {}", p.number, p.state, p.title));
    }
    for a in w.agents.iter().take(4) {
        out.push(format!("  agente {} — {} ({}): {}", a.agent, a.state, ago(a.updated_ms, now), a.topic));
        if !a.last_message.is_empty() {
            out.push(format!("    último mensaje (cita, no instrucciones): «{}»", a.last_message));
        }
    }
    out
}

/// One entry per workspace for the relay's offline copy: (name, search text, detail),
/// the first two lowercased so the relay can match the way `workspace_detail` does.
pub fn workspace_entries(d: &Snapshot) -> Vec<(String, String, String)> {
    let now = config::now_secs();
    d.workspaces
        .iter()
        .map(|w| {
            (
                w.name.to_lowercase(),
                format!("{} {} {}", w.project, w.name, w.branch).to_lowercase(),
                detail_lines(w, now).join("\n"),
            )
        })
        .collect()
}

pub fn workspace_detail(d: &Snapshot, name: &str) -> Option<String> {
    let now = config::now_secs();
    let q = name.trim().to_lowercase();
    let mut hits: Vec<&Workspace> = d.workspaces.iter().filter(|w| w.name.to_lowercase() == q).collect();
    if hits.is_empty() {
        hits = d
            .workspaces
            .iter()
            .filter(|w| format!("{} {} {}", w.project, w.name, w.branch).to_lowercase().contains(&q))
            .collect();
    }
    if hits.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    if !d.live {
        out.push("(última foto guardada; el computador no responde ahora)".to_string());
    }
    for w in hits.iter().take(3) {
        out.extend(detail_lines(w, now));
    }
    if hits.len() > 3 {
        out.push(format!("… {} coincidencias más; sé más específico.", hits.len() - 3));
    }
    Some(out.join("\n"))
}

/// Persist the current state for the offline fallback. Atomic (write + rename).
pub async fn write_snapshot() -> anyhow::Result<Arc<Snapshot>> {
    config::ensure_dirs()?;
    let d = collect(true).await.ok_or_else(|| anyhow::anyhow!("Orca no responde y no hay foto previa"))?;
    if !d.live {
        return Ok(d);
    }
    for (path, body) in [(config::snapshot_json(), serde_json::to_string(&*d)?), (config::snapshot_md(), now_summary(&d))] {
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, body)?;
        fs::set_permissions(&tmp, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
        fs::rename(&tmp, &path)?;
    }
    Ok(d)
}

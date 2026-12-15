//! Paths and knobs. Everything is overridable by env so tests can point at fakes.

use std::{
    env, fs,
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::PathBuf,
    time::Duration,
};

use base64::Engine;

pub const MAX_PENDING: i64 = 20; // flood limit for proposals awaiting a decision
pub const MAX_TITLE: usize = 120;
pub const MAX_BODY: usize = 4000;
pub const PROPOSAL_TTL_DAYS: f64 = 14.0;

fn home() -> PathBuf {
    PathBuf::from(env::var("HOME").unwrap_or_else(|_| "/".into()))
}

fn path(var: &str, default: &str) -> PathBuf {
    env::var(var).map(PathBuf::from).unwrap_or_else(|_| home().join(default))
}

fn num<T: std::str::FromStr>(var: &str, default: T) -> T {
    env::var(var).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

pub fn data_dir() -> PathBuf {
    path("ORCA_BRIDGE_DATA", ".local/share/orca-bridge")
}
pub fn orca_bin() -> PathBuf {
    path("ORCA_BRIDGE_ORCA_BIN", ".orca/cli/bin/orca")
}
pub fn transcripts_dir() -> PathBuf {
    path("ORCA_BRIDGE_TRANSCRIPTS", ".claude/projects")
}
pub fn host() -> String {
    env::var("ORCA_BRIDGE_HOST").unwrap_or_else(|_| "127.0.0.1".into())
}
pub fn port() -> u16 {
    num("ORCA_BRIDGE_PORT", 8765)
}
/// Extra `Host` values accepted (the public tunnel hostname), comma separated.
pub fn allowed_hosts() -> Vec<String> {
    let mut v = vec!["localhost".to_string(), "127.0.0.1".to_string(), "::1".to_string()];
    if let Ok(extra) = env::var("ORCA_BRIDGE_ALLOWED_HOSTS") {
        v.extend(extra.split(',').map(str::trim).filter(|s| !s.is_empty()).map(String::from));
    }
    v
}
pub fn orca_timeout() -> Duration {
    Duration::from_secs_f64(num("ORCA_BRIDGE_ORCA_TIMEOUT", 4.0))
}
pub fn state_cache() -> Duration {
    Duration::from_secs_f64(num("ORCA_BRIDGE_STATE_CACHE", 5.0))
}
pub fn history_days() -> u64 {
    num("ORCA_BRIDGE_HISTORY_DAYS", 90)
}

pub fn snapshot_json() -> PathBuf {
    data_dir().join("snapshot.json")
}
pub fn snapshot_md() -> PathBuf {
    data_dir().join("snapshot.md")
}
pub fn queue_db() -> PathBuf {
    data_dir().join("queue.db")
}
pub fn history_db() -> PathBuf {
    data_dir().join("history.db")
}

pub fn ensure_dirs() -> std::io::Result<()> {
    let d = data_dir();
    fs::create_dir_all(&d)?;
    fs::set_permissions(&d, fs::Permissions::from_mode(0o700))
}

/// Bearer token for the connector. Created once with 0600 permissions.
pub fn token() -> anyhow::Result<String> {
    if let Ok(t) = env::var("ORCA_BRIDGE_TOKEN") {
        if !t.is_empty() {
            return Ok(t);
        }
    }
    ensure_dirs()?;
    let file = data_dir().join("token");
    if !file.exists() {
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).map_err(|e| anyhow::anyhow!("no entropy: {e}"))?;
        let tok = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
        let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&file)?;
        f.write_all(tok.as_bytes())?;
    }
    Ok(fs::read_to_string(file)?.trim().to_string())
}

/// How the owner of this machine is named in answers. Set `ORCA_BRIDGE_OWNER`
/// or write the name to `<data dir>/owner`.
pub fn owner() -> String {
    static OWNER: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    OWNER
        .get_or_init(|| {
            env::var("ORCA_BRIDGE_OWNER")
                .ok()
                .or_else(|| fs::read_to_string(data_dir().join("owner")).ok())
                .map(|s| s.trim().chars().take(40).collect::<String>())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "el usuario".into())
        })
        .clone()
}

/// Which sessions the history index may hold, by working directory. Set
/// `ORCA_BRIDGE_INDEX_ROOTS` (colon-separated absolute prefixes) or write one
/// prefix per line to `<data dir>/index.roots`. With nothing configured, only
/// sessions that ran under `~/orca/workspaces/` are indexed.
pub fn index_roots() -> Vec<String> {
    static ROOTS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    ROOTS
        .get_or_init(|| {
            let raw = env::var("ORCA_BRIDGE_INDEX_ROOTS")
                .ok()
                .map(|v| v.replace(':', "\n"))
                .or_else(|| fs::read_to_string(data_dir().join("index.roots")).ok())
                .unwrap_or_default();
            raw.lines().map(|l| l.trim().trim_end_matches('/').to_string()).filter(|l| l.starts_with('/')).collect()
        })
        .clone()
}

pub fn indexable(cwd: &str) -> bool {
    let roots = index_roots();
    if roots.is_empty() {
        let default = home().join("orca/workspaces");
        return std::path::Path::new(cwd).starts_with(&default) && std::path::Path::new(cwd) != default;
    }
    roots.iter().any(|r| cwd == r || cwd.strip_prefix(r.as_str()).is_some_and(|rest| rest.starts_with('/')))
}

pub fn now_secs() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn setting(var: &str, file: &str, what: &str) -> anyhow::Result<String> {
    if let Ok(v) = env::var(var) {
        if !v.trim().is_empty() {
            return Ok(v.trim().to_string());
        }
    }
    let path = data_dir().join(file);
    let v = fs::read_to_string(&path).map_err(|_| anyhow::anyhow!("falta {what}: define {var} o crea {}", path.display()))?;
    Ok(v.trim().to_string())
}

/// Base URL of the cloud relay, e.g. `https://orca-bridge.example.workers.dev`.
pub fn relay_url() -> anyhow::Result<String> {
    setting("ORCA_BRIDGE_RELAY_URL", "relay.url", "la URL del relay")
}

/// Token this machine presents to the relay. It is not the connector token.
pub fn relay_agent_token() -> anyhow::Result<String> {
    setting("ORCA_BRIDGE_RELAY_AGENT_TOKEN", "relay-agent.token", "el token del agente")
}

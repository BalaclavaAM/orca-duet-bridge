//! Secret redaction. Everything that leaves the machine passes through [`clean`].
//!
//! Order matters: specific formats first (so the label is informative), then
//! name-based assignments, then a high-entropy fallback for unknown formats.

use std::{collections::HashMap, sync::LazyLock};

use regex::{Captures, Regex};

fn re(p: &str) -> Regex {
    Regex::new(p).expect("static regex")
}

static PATTERNS: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    vec![
        ("private-key", re(r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)")),
        ("anthropic-key", re(r"\bsk-ant-[A-Za-z0-9_\-]{16,}")),
        ("openai-key", re(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{20,}")),
        ("github-token", re(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})")),
        ("aws-key", re(r"\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b")),
        ("slack-token", re(r"\bxox[abeoprs]-[A-Za-z0-9\-]{10,}")),
        ("slack-webhook", re(r"https://hooks\.slack\.com/services/[A-Za-z0-9/]+")),
        ("google-key", re(r"\bAIza[0-9A-Za-z_\-]{30,}")),
        ("stripe-key", re(r"\b(?:sk|rk|pk|whsec)_(?:live|test)?_?[0-9a-zA-Z]{16,}")),
        ("npm-token", re(r"\bnpm_[A-Za-z0-9]{30,}")),
        ("jwt", re(r"\beyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{4,}")),
    ]
});

static AUTH_HEADER: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)\b(bearer|basic|token)\s+[A-Za-z0-9._~+/=\-]{16,}"));
static URL_CREDS: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)\b([a-z][a-z0-9+.\-]*://)[^\s/:@]+:[^\s/@]+@"));

/// A name that smells like a secret (`DATABASE_PASSWORD`, `client_secret`, `apiKey`...).
const SECRET_NAME: &str = r"[A-Za-z0-9_.\-]*(?:secret|token|passw(?:or)?d|pwd|api[_\-]?key|private[_\-]?key|access[_\-]?key|client[_\-]?secret|credential|auth|signature|cookie|session[_\-]?id|dsn|connection[_\-]?string)[A-Za-z0-9_.\-]*";

/// Quoted keys first (`"client_secret": "..."`), so an outer `NAME:` cannot swallow the key as its value.
static QUOTED: LazyLock<Regex> = LazyLock::new(|| {
    re(&format!(r#"(?i)(?P<name>["']{SECRET_NAME}["'])(?P<sep>\s*[:=]\s*)["'](?P<val>[^"'\n]{{4,}})["']"#))
});
static ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
    re(&format!(r#"(?i)(?P<name>\b{SECRET_NAME})(?P<sep>\s*[:=]\s*)["']?(?P<val>[^\s"',;}}{{\]\[]{{6,}})["']?"#))
});

static CANDIDATE: LazyLock<Regex> = LazyLock::new(|| re(r"[A-Za-z0-9+/=_\-]{32,}"));
static UUIDISH: LazyLock<Regex> =
    LazyLock::new(|| re(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"));

fn tag(label: &str) -> String {
    format!("[REDACTED:{label}]")
}

fn entropy(s: &str) -> f64 {
    let n = s.len() as f64;
    let mut counts: HashMap<u8, f64> = HashMap::new();
    for b in s.bytes() {
        *counts.entry(b).or_default() += 1.0;
    }
    -counts.values().map(|c| (c / n) * (c / n).log2()).sum::<f64>()
}

fn looks_secret(tok: &str) -> bool {
    if tok.bytes().all(|b| b.is_ascii_hexdigit()) {
        return tok.len() >= 48; // 40-hex git SHAs stay; longer hex is likely key material
    }
    if UUIDISH.is_match(tok) && tok.len() <= 80 {
        return false;
    }
    if tok.matches('/').count() >= 2 && entropy(tok) < 4.3 {
        return false; // a path, not a blob
    }
    let classes = [
        tok.bytes().any(|b| b.is_ascii_lowercase()),
        tok.bytes().any(|b| b.is_ascii_uppercase()),
        tok.bytes().any(|b| b.is_ascii_digit()),
    ]
    .iter()
    .filter(|x| **x)
    .count();
    classes >= 3 && entropy(tok) >= 4.0
}

fn mask(c: &Captures) -> String {
    if c["val"].starts_with("[REDACTED") {
        return c[0].to_string();
    }
    format!("{}{}{}", &c["name"], &c["sep"], tag("value"))
}

/// Truncate on a character boundary, with an ellipsis.
pub fn truncate(s: &str, limit: usize) -> String {
    if s.chars().count() <= limit {
        return s.to_string();
    }
    let mut out: String = s.chars().take(limit.saturating_sub(1)).collect();
    out.truncate(out.trim_end().len());
    out.push('…');
    out
}

/// Redact secrets and optionally truncate.
pub fn clean(text: &str, limit: Option<usize>) -> String {
    if text.is_empty() {
        return String::new();
    }
    let mut out = text.to_string();
    for (label, pat) in PATTERNS.iter() {
        out = pat.replace_all(&out, tag(label).as_str()).into_owned();
    }
    out = AUTH_HEADER
        .replace_all(&out, |c: &Captures| format!("{} {}", &c[1], tag("auth-header")))
        .into_owned();
    out = URL_CREDS
        .replace_all(&out, |c: &Captures| format!("{}{}@", &c[1], tag("url-credentials")))
        .into_owned();
    out = QUOTED.replace_all(&out, mask).into_owned();
    out = ASSIGN.replace_all(&out, mask).into_owned();
    out = CANDIDATE
        .replace_all(&out, |c: &Captures| {
            if looks_secret(&c[0]) { tag("high-entropy") } else { c[0].to_string() }
        })
        .into_owned();
    match limit {
        Some(n) => truncate(&out, n),
        None => out,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn benign_text_is_untouched() {
        for t in [
            "commit 1584fbe58d490339ca89e47f3d5377eca59e9c7b en la rama feat/facturacion-lote-erp",
            "worktree 55e1027f-655e-4077-96a7-3a058bb2fd8f en /home/ada/orca/workspaces/backend/calidad-leads",
            "ver https://github.com/acme/backend/pull/4126 y src/app/facturacion/components/lote.component.ts",
            "el token de paginación se llama next_cursor y la autenticación la hace el middleware",
        ] {
            assert_eq!(clean(t, None), t);
        }
    }

    #[test]
    fn nested_key_inside_header_is_caught() {
        let out = clean(r#"curl -H "Authorization: "client_secret": "u7rePFTaEzp3o6IcAne5n1ZKW6"" https://api"#, None);
        assert!(!out.contains("u7rePFTaEzp3o6IcAne5n1ZKW6"), "{out}");
    }

    #[test]
    fn truncation_respects_utf8() {
        assert_eq!(truncate("canónico", 4), "can…");
    }
}

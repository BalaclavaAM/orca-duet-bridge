//! Secret redaction and text hygiene. Everything that leaves the machine, is
//! stored in the index, or is shown on a terminal passes through here.
//!
//! Order matters: specific formats first (so the label is informative), then
//! name-based assignments, then context and entropy fallbacks for unknown
//! formats. This is a filter for known shapes and high-entropy strings; it
//! cannot recognise a secret that looks like ordinary prose.

use std::{collections::HashMap, sync::LazyLock};

use regex::{Captures, Regex};

fn re(p: &str) -> Regex {
    Regex::new(p).expect("static regex")
}

static PATTERNS: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    vec![
        (
            "private-key",
            re(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----(?:(?s:.{0,8000}?)-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|(?:\s*[A-Za-z0-9+/=]{20,})*)"),
        ),
        ("anthropic-key", re(r"\bsk-ant-[A-Za-z0-9_\-]{16,}")),
        ("openai-key", re(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{20,}")),
        ("github-token", re(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})")),
        ("gitlab-token", re(r"\bgl(?:pat|dt|rt|cbt|ptt|ft|soat)-[A-Za-z0-9_\-]{16,}")),
        ("aws-key", re(r"\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b")),
        ("slack-token", re(r"\bxox[abeoprs]-[A-Za-z0-9\-]{10,}")),
        ("slack-webhook", re(r"https://hooks\.slack\.com/services/[A-Za-z0-9/]+")),
        ("google-key", re(r"\bAIza[0-9A-Za-z_\-]{30,}")),
        ("stripe-key", re(r"\b(?:(?:sk|rk|pk)_(?:live|test)_|whsec_)[0-9a-zA-Z]{16,}")),
        ("age-key", re(r"\bAGE-SECRET-KEY-1[A-Z0-9]{20,}")),
        ("password-hash", re(r"\$(?:1|5|6|2[aby]|apr1|argon2i|argon2d|argon2id)\$[^\s:]{8,}")),
        ("npm-token", re(r"\bnpm_[A-Za-z0-9]{30,}")),
        ("pypi-token", re(r"\bpypi-[A-Za-z0-9_\-]{40,}")),
        ("huggingface-token", re(r"\bhf_[A-Za-z0-9]{30,}")),
        ("digitalocean-token", re(r"\bdo[por]_v1_[a-f0-9]{40,}")),
        ("shopify-token", re(r"\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{24,}")),
        ("sendgrid-key", re(r"\bSG\.[A-Za-z0-9_\-]{16,}(?:\.[A-Za-z0-9_\-]{8,})?")),
        ("mailgun-key", re(r"\bkey-[0-9a-f]{32}\b")),
        ("twilio-key", re(r"\bSK[0-9a-f]{32}\b")),
        ("telegram-token", re(r"\b\d{8,10}:[A-Za-z0-9_\-]{35}\b")),
        ("jwt", re(r"\beyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{4,}")),
    ]
});

/// `pre` (and `post`) are kept, what sits between them is replaced.
static PREFIXED: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    vec![
        // Authorization: Basic dXNlcjpwYXNz  (any length once the header name is there)
        ("auth-header", re(r#"(?i)(?P<pre>\bauthorization\s*[:=]\s*["']?(?:basic|bearer|digest|token|negotiate|api-?key)\s+)[^\s"']+"#)),
        ("auth-header", re(r#"(?i)(?P<pre>\bauthorization\s*[:=]\s*["']?[a-z][\w\-]*\s+)[^\s"']*[0-9+/=_\-][^\s"']*"#)),
        ("auth-header", re(r"(?i)(?P<pre>\b(?:bearer|basic|token)\s+)[A-Za-z0-9._~+/=\-]{16,}")),
        // scheme://user:password@  and  scheme://:password@
        ("url-credentials", re(r"(?i)(?P<pre>\b[a-z][a-z0-9+.\-]*://)[^\s/:@]*:(?:[^\s/@]+|[^\s/@0-9][^\s@]*|[0-9]+[^\s/@0-9][^\s@]*)(?P<post>@)")),
        // scheme://<long token>@   (DSN-style)
        ("url-credentials", re(r"(?i)(?P<pre>\b[a-z][a-z0-9+.\-]*://)[A-Za-z0-9_\-]{16,}(?P<post>@)")),
        // ?code=...&sig=...
        (
            "url-parameter",
            re(r#"(?i)(?P<pre>[?&](?:code|sig|signature|token|access_token|id_token|refresh_token|key|api_key|apikey|password|secret|client_secret)=)[^&\s#"']{6,}"#),
        ),
        // --password X, --token=X
        (
            "cli-argument",
            re(r#"(?im)(?P<pre>(?:^|\s)--?(?:[a-z\-]*password|passwd|pass|token|secret|api-key|apikey|access-key|private-key)(?:=|\s+)["']?)[^\s"'$][^\s"']{2,}"#),
        ),
        ("cli-argument", re(r#"(?i)(?P<pre>\bsshpass\s+-p\s*["']?)[^\s"']+"#)),
        ("cli-argument", re(r#"(?i)(?P<pre>\bidentified\s+by\s+["'])[^"'\n]+"#)),
        ("cli-argument", re(r#"(?im)(?P<pre>(?:^|\s)-(?:store|key)pass\s+["']?)[^\s"']+"#)),
        ("cli-argument", re(r#"(?P<pre>\blogin\b[^\n|;&]*?\s-p\s+["']?)[^\s"'\-][^\s"']*"#)),
        ("cli-argument", re(r#"(?P<pre>\b(?:curl|http|https)\b[^\n|;&]*?\s-[ua]\s*["']?[A-Za-z0-9_.\-]+:)[^\s"'/][^\s"']*"#)),
        ("cli-argument", re(r#"(?P<pre>\b(?:docker\s+login|htpasswd)\b[^\n|;&]*?\s-p\s+["']?)[^\s"']+"#)),
        ("cli-argument", re(r#"(?P<pre>\bredis-cli\b[^\n|;&]*?\s-a\s+["']?)[^\s"']+"#)),
        ("cli-argument", re(r#"(?P<pre>\bopenssl\b[^\n|;&]*?\s-k\s+["']?)[^\s"']+"#)),
        ("cli-argument", re(r#"(?P<pre>\bssh-keygen\b[^\n|;&]*?\s-N\s+["']?)[^\s"']+"#)),
        ("cli-argument", re(r#"(?P<pre>\bzip\b[^\n|;&]*?\s-P\s+["']?)[^\s"']+"#)),
        ("cli-argument", re(r"(?P<pre>\b7z\b[^\n|;&]*?\s-p)[^\s]+")),
        // database and directory clients: -p / -P / -w <value>; a port is all digits and stays
        (
            "cli-argument",
            re(r#"(?P<pre>\b(?:sqlcmd|mongo|mongosh|mongodump|ldapsearch|ldapadd|ldapmodify|ldapwhoami)\b[^\n|;&]*?\s-(?:p|P|w)\s+["']?)[^\s"'\-0-9][^\s"']*|(?P<pre2>\b(?:sqlcmd|mongo|mongosh|mongodump|ldapsearch|ldapadd|ldapmodify|ldapwhoami)\b[^\n|;&]*?\s-(?:p|P|w)\s+["']?)[0-9]+[^\s"'0-9][^\s"']*"#),
        ),
        ("cli-argument", re(r#"(?P<pre>\bhtpasswd\s+-\w*b\w*\s+\S+\s+\S+\s+)[^\s"']+"#)),
        ("cli-argument", re(r"(?P<pre>\bmysql(?:dump|admin)?\b[^\n|;&]*?\s-p)[^\s]+")),
        ("cli-argument", re(r#"(?i)(?P<pre>\bcurl\b[^\n|;&]*?\s(?:-u|--user)\s+["']?[^\s:"']+:)[^\s"']+"#)),
    ]
});

/// A name that smells like a secret (`DATABASE_PASSWORD`, `client_secret`, `apiKey`, `DB_PASS`...).
const SECRET_NAME: &str = r"[A-Za-z0-9_.\-]*(?:secret|token|passw(?:or)?d|passphrase|pwd|contrasena|[_.\-]pass\b|\bpass\b|\bclave\b|\bpw\b|pgpass|[_.\-]pat\b|[_.\-]salt\b|\bsalt\b|contraseña|api[_\-]?key|[_.\-]key\b|private[_\-]?key|access[_\-]?key|client[_\-]?secret|credential|authorization|\bauth\b|[_.\-]auth\b|signature|cookie|session[_\-]?id|dsn|connection[_\-]?string|totp)[A-Za-z0-9_.\-]*";

/// Quoted keys first (`"client_secret": "..."`), so an outer `NAME:` cannot swallow the key as its value.
static QUOTED_KEY: LazyLock<Regex> = LazyLock::new(|| {
    re(&format!(
        r#"(?i)(?P<name>\\?["']{SECRET_NAME}\\?["'])(?P<sep>\s*[:=]\s*)(?P<q>\\?["'])(?P<val>[^"'\\\n]{{3,}})\\?["']"#
    ))
});
/// `name: "value with spaces"`, also with JSON-escaped quotes (`\"name\":\"value\"`).
static DOUBLE_QUOTED: LazyLock<Regex> = LazyLock::new(|| {
    re(&format!(
        r#"(?i)(?P<name>\\?["']?\b{SECRET_NAME}\\?["']?)(?P<sep>\s*[:=]\s*)(?P<q>\\?")(?P<val>[^"\\\n]{{3,}})\\?""#
    ))
});
static SINGLE_QUOTED: LazyLock<Regex> = LazyLock::new(|| {
    re(&format!(r#"(?i)(?P<name>["']?\b{SECRET_NAME}["']?)(?P<sep>\s*[:=]\s*)(?P<q>')(?P<val>[^'\n]{{3,}})'"#))
});
static ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
    re(&format!(r#"(?i)(?P<name>\b{SECRET_NAME})(?P<sep>\s*[:=]\s*)(?P<q>["']?)(?P<val>[^\s"';}}{{\]\[]{{6,}})["']?"#))
});
/// Unambiguous names get a shorter minimum (`password: abc12`).
static STRONG_ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
    re(r#"(?i)(?P<name>\b[A-Za-z0-9_.\-]*(?:passw(?:or)?d|passphrase|pwd|secret|contraseña)[A-Za-z0-9_.\-]*)(?P<sep>\s*[:=]\s*)(?P<q>["']?)(?P<val>[^\s"']{3,})["']?"#)
});
/// `password is hunter2`, `la clave del wifi es X`, `| password | hunter2 |`,
/// `password -> X`, `password (prod): X`, `password for ada@db: X`.
static SPOKEN: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?i)(?P<name>\b(?:passw(?:or)?d|passphrase|contraseña|contrasena|clave|pwd|pw))(?P<sep>(?:\s+(?:[\w@.]+\s+){0,3}(?:is|es)\s+|\s*\([^)\n]{0,24}\)\s*[:=]\s*|\s+(?:for|de|para)\s+\S+\s*[:=]\s*|\s*(?:->|→|\|)\s*))(?P<val>[^\s|]{4,})")
});
/// netrc style: `password hunter2`.
static SPOKEN_BARE: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?i)(?P<name>\b(?:passw(?:or)?d|passphrase|contraseña))(?P<sep>\s+)(?P<val>[^\s|]{4,})")
});
static STRONG_NAME: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)passw(?:or)?d|passphrase|pwd|secret|contraseña|private[_\-]?key|api[_\-]?key|access[_\-]?key"));

/// A key-ish word shortly before an opaque value: `clave 9f86d081...`, `api key: <uuid>`.
static IN_CONTEXT: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?P<pre>(?i:\b(?:key|token|secret|clave|llave|seed|semilla|otp|totp)\w*\b)[^\n,.;]{0,12}?[\s:=(\x22'])(?P<val>(?i:[a-f0-9]{32,}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})|[A-Z2-7]{16,})\b")
});

/// Words that say the identifier nearby is a commit, a build or a record, not a credential.
static NOT_A_KEY: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?i)commit|sha|hash|checksum|worktree|workspace|sesi[oó]n|session|build|cache|uuid|primary|foreign|\bid\b")
});
/// A candidate token, with the prefix that marks it as a published digest rather than a secret.
static CANDIDATE: LazyLock<Regex> = LazyLock::new(|| {
    re(r#"(?i)(?P<pfx>base64,|sha(?:1|256|384|512)[:\-]|md5(?:sum)?:?\s+|checksum\s*[:=]\s*"?|digest\s*[:=]\s*"?|h1:|--hash=\S*:|(?:trace|span|request|correlation)_?id\s*[:=]\s*"?|etag:\s*"?)?(?P<tok>[A-Za-z0-9+/=_\-]{20,})"#)
});
static CODE_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    re(r"^(?:[A-Za-z_$][\w$]*(?:\.[\w$]+)+[,;)]*|[A-Za-z_][\w]*[,)]+|\$\{?[A-Za-z_]\w*\}?[;,]?|=.*|<.*|&.*|[A-Za-z_]\w*<.*)$")
});
static INTEGRITY: LazyLock<Regex> = LazyLock::new(|| re(r"^sha(?:1|256|384|512)-"));
static UUID: LazyLock<Regex> =
    LazyLock::new(|| re(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"));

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

fn classes(tok: &str) -> usize {
    [
        tok.bytes().any(|b| b.is_ascii_lowercase()),
        tok.bytes().any(|b| b.is_ascii_uppercase()),
        tok.bytes().any(|b| b.is_ascii_digit()),
    ]
    .iter()
    .filter(|x| **x)
    .count()
}

/// How often the kind of character changes, ignoring separators and the
/// capital that starts a word. Random tokens flip constantly; identifiers,
/// paths and branch names run in words.
fn churn(tok: &str) -> f64 {
    let kind = |b: u8| match b {
        b'a'..=b'z' => 1,
        b'A'..=b'Z' => 2,
        b'0'..=b'9' => 3,
        _ => 0,
    };
    let (mut flips, mut n, mut prev) = (0usize, 0usize, 0);
    for b in tok.bytes() {
        let k = kind(b);
        if k == 0 {
            prev = 0;
            continue;
        }
        n += 1;
        if prev != 0 && k != prev && !(prev == 2 && k == 1) {
            flips += 1;
        }
        prev = k;
    }
    if n == 0 { 0.0 } else { flips as f64 / n as f64 }
}

fn looks_secret(tok: &str) -> bool {
    if tok.bytes().all(|b| b.is_ascii_hexdigit()) {
        // A bare 40-hex is almost always a git commit; other long hex is treated as key material.
        return tok.len() >= 32 && tok.len() != 40;
    }
    if UUID.is_match(tok) || INTEGRITY.is_match(tok) {
        return false; // an exact UUID or a lockfile integrity hash
    }
    if tok.matches('/').count() >= 2 && entropy(tok) < 4.3 {
        return false; // a path, not a blob
    }
    let (e, c, flips) = (entropy(tok), classes(tok), churn(tok));
    if tok.len() < 32 {
        return c >= 3 && e >= 3.8 && flips >= 0.35;
    }
    flips >= 0.27 && c >= 2 && e >= 3.7
}

/// A value that does not read like a word, a number, a type or a path.
fn opaque(val: &str) -> bool {
    let v = val.trim_end_matches(['.', ',', ';', ':', ')', '!', '?']);
    if v.starts_with(['/', '~', '.', '$', '<', '{']) || v.contains('(') || v.contains("://") {
        return false;
    }
    let digit = v.chars().any(|c| c.is_ascii_digit());
    let alpha = v.chars().any(|c| c.is_alphabetic());
    let mixed = v.chars().any(|c| c.is_lowercase()) && v.chars().skip(1).any(|c| c.is_uppercase());
    (digit && alpha) || mixed || (v.len() >= 16 && entropy(v) >= 3.6 && !v.contains('_') && !v.contains('-'))
}

/// Mask when the name is unambiguous or the value looks opaque, unless the
/// value is code (a variable, a call, a type) or a plain short word.
fn mask_if(c: &Captures) -> String {
    let v = &c["val"];
    const WORDS: [&str; 16] = [
        "string", "str", "boolean", "bool", "number", "int", "true", "false", "null", "none", "nil", "undefined",
        "required", "optional", "any", "text",
    ];
    let bare = v.trim_end_matches([';', ',', '.', ')', '|', '?']);
    let quoted = c.name("q").is_some_and(|q| !q.as_str().is_empty());
    let code = !quoted
        && (v.starts_with(['/', '~']) || v.contains('(') || v.contains('[') || CODE_VALUE.is_match(v)
            || WORDS.contains(&bare.to_lowercase().as_str()));
    let plain_word = !quoted && bare.chars().count() <= 12 && bare.chars().all(|ch| ch.is_lowercase());
    let name = &c["name"];
    // `DB_PASS=perrogatocasa`: an environment-style assignment to a secret-like
    // name is masked whatever the value looks like, unless it is a number, a
    // reference to another variable, or the name says it is not the secret itself.
    let upper = name.to_uppercase();
    let env_style = c["sep"].trim() == "="
        && name.len() >= 4
        && name.chars().all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit() || ch == '_')
        && !["_URL", "_URI", "_NAME", "_PATH", "_FILE", "_ID", "_HEADER", "_TTL", "_EXPIRY"].iter().any(|s| upper.ends_with(s))
        && !bare.chars().all(|ch| ch.is_ascii_digit());
    // An identifier in snake_case or camelCase is a variable, not a literal.
    let identifier = !quoted
        && !env_style
        && bare.chars().all(|ch| ch.is_ascii_alphabetic() || ch == '_')
        && (bare.contains('_') || bare.chars().skip(1).any(|ch| ch.is_ascii_uppercase()));
    // `$VAR` or `${VAR}` and nothing else is a reference to a secret, not the secret.
    let reference = v.strip_prefix('$').is_some_and(|r| {
        let r = r.strip_prefix('{').map(|x| x.trim_end_matches('}')).unwrap_or(r);
        !r.is_empty() && r.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '_') && !r.starts_with(|ch: char| ch.is_ascii_digit())
            && r.chars().all(|ch| !ch.is_ascii_lowercase())
    });
    if code || identifier || reference {
        return c[0].to_string();
    }
    if env_style {
        return mask(c);
    }
    if (STRONG_NAME.is_match(&c["name"]) && !plain_word) || opaque(v) { mask(c) } else { c[0].to_string() }
}

fn mask(c: &Captures) -> String {
    if c["val"].starts_with("[REDACTED") {
        return c[0].to_string();
    }
    let q = c.name("q").map(|m| m.as_str()).unwrap_or("");
    format!("{}{}{q}{}{q}", &c["name"], &c["sep"], tag("value"))
}

/// Remove characters that can hide or rewrite text on a terminal or in a
/// prompt: C0/C1 controls (escape sequences), DEL, bidi overrides, zero-width
/// and invisible format characters. Tabs become spaces; newlines survive only
/// when asked for.
pub fn strip_controls(s: &str, keep_newlines: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\n' | '\u{2028}' | '\u{2029}' => out.push(if keep_newlines { '\n' } else { ' ' }),
            '\t' => out.push(' '),
            c if c.is_control() => {} // C0, DEL, C1
            // characters that render as nothing or as a blank cell
            '\u{2800}' | '\u{3164}' | '\u{115F}' | '\u{1160}' | '\u{FFA0}' => out.push(' '),
            '\u{00AD}' | '\u{061C}' | '\u{180E}' | '\u{FEFF}' | '\u{034F}' | '\u{17B4}' | '\u{17B5}' => {}
            '\u{180B}'..='\u{180F}' | '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}' | '\u{1D173}'..='\u{1D17A}' => {}
            // overlays that strike through or cover the text they follow
            '\u{0334}'..='\u{0338}' | '\u{20D0}'..='\u{20FF}' => {}
            '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{206F}' => {}
            '\u{FFF0}'..='\u{FFFB}' | '\u{E0000}'..='\u{E0FFF}' | '\u{1BCA0}'..='\u{1BCA3}' | '\u{13430}'..='\u{1343F}' => {}
            c => out.push(c),
        }
    }
    out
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

/// Redact secrets, drop control characters and optionally truncate.
pub fn clean(text: &str, limit: Option<usize>) -> String {
    if text.is_empty() {
        return String::new();
    }
    let mut out = strip_controls(text, true);
    for (label, pat) in PATTERNS.iter() {
        out = pat.replace_all(&out, tag(label).as_str()).into_owned();
    }
    for (label, pat) in PREFIXED.iter() {
        out = pat
            .replace_all(&out, |c: &Captures| {
                let pre = c.name("pre").or_else(|| c.name("pre2")).map(|m| m.as_str()).unwrap_or("");
                format!("{pre}{}{}", tag(label), c.name("post").map(|m| m.as_str()).unwrap_or(""))
            })
            .into_owned();
    }
    for pat in [&*QUOTED_KEY, &*DOUBLE_QUOTED, &*SINGLE_QUOTED, &*STRONG_ASSIGN, &*ASSIGN] {
        out = pat.replace_all(&out, mask_if).into_owned();
    }
    for pat in [&*SPOKEN, &*SPOKEN_BARE] {
        out = pat
            .replace_all(&out, |c: &Captures| {
                let v = &c["val"];
                if opaque(v) && !CODE_VALUE.is_match(v) { mask(c) } else { c[0].to_string() }
            })
            .into_owned();
    }
    out = IN_CONTEXT
        .replace_all(&out, |c: &Captures| {
            if NOT_A_KEY.is_match(&c["pre"]) { c[0].to_string() } else { format!("{}{}", &c["pre"], tag("value")) }
        })
        .into_owned();
    out = CANDIDATE
        .replace_all(&out, |c: &Captures| {
            if c.name("pfx").is_none() && looks_secret(&c["tok"]) { tag("high-entropy") } else { c[0].to_string() }
        })
        .into_owned();
    match limit {
        Some(n) => truncate(&out, n),
        None => out,
    }
}

/// [`clean`] for a value shown inside one line of a larger answer: a single
/// line, no control characters, and no way to close the «…» quote it sits in.
pub fn inline(text: &str, limit: usize) -> String {
    let flat = strip_controls(text, false).replace('«', "‹").replace('»', "›");
    let flat = flat.split_whitespace().collect::<Vec<_>>().join(" ");
    clean(&flat, Some(limit))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn benign_text_is_untouched() {
        for s in [
            "commit 1584fbe58d490339ca89e47f3d5377eca59e9c7b en la rama feat/facturacion-lote-erp",
            "worktree 55e1027f-655e-4077-96a7-3a058bb2fd8f en /home/ada/orca/workspaces/backend/calidad-leads",
            "ver https://github.com/acme/backend/pull/4126 y src/app/facturacion/components/lote.component.ts",
            "el token de paginación se llama next_cursor y la autenticación la hace el middleware",
            "el password field del formulario no valida y el password reset falla; author: Ada Lovelace",
            "http://localhost:8080/ruta/usuario@dominio y https://example.com:8443/x",
        ] {
            assert_eq!(clean(s, None), s);
        }
    }

    #[test]
    fn nested_key_inside_header_is_caught() {
        let out = clean(r#"Authorization: "client_secret": "Zq8LmN4pRt7vWx2yBc5dEf9gHj""#, None);
        assert!(!out.contains("Zq8LmN4pRt7v"), "{out}");
    }

    #[test]
    fn truncation_respects_utf8() {
        assert_eq!(truncate("áéíóú", 3), "áé…");
    }

    #[test]
    fn terminal_escapes_and_invisible_characters_are_removed() {
        let s = "visible\x1b[1A\x1b[2K\roculto\u{202e}\u{200b}\u{9b}fin";
        assert_eq!(strip_controls(s, true), "visible[1A[2Kocultofin");
        assert_eq!(inline("uno\ndos «x»\ttres", 80), "uno dos ‹x› tres");
    }
}

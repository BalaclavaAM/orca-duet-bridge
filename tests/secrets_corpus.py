"""Synthetic secrets (generated, never real) in the formats agents actually leak."""
import base64
import hashlib
import json


def _r(seed: str, n: int, alphabet: str) -> str:
    out, i = "", 0
    while len(out) < n:
        for b in hashlib.sha256(f"{seed}{i}".encode()).digest():
            out += alphabet[b % len(alphabet)]
        i += 1
    return out[:n]


AN = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
UP = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"


def _b64(o: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(o).encode()).rstrip(b"=").decode()


SECRETS = {
    "anthropic": "sk-ant-api03-" + _r("a", 60, AN),
    "openai": "sk-proj-" + _r("o", 48, AN),
    "github": "ghp_" + _r("g", 36, AN),
    "github_pat": "github_pat_" + _r("gp", 60, AN),
    "aws": "AKIA" + _r("aws", 16, UP),
    "slack": "xoxb-" + _r("s1", 12, "0123456789") + "-" + _r("s2", 24, AN),
    "google": "AIza" + _r("goo", 35, AN),
    "stripe": "sk_live_" + _r("st", 32, AN),
    "jwt": f"{_b64({'alg': 'HS256', 'typ': 'JWT'})}.{_b64({'sub': 'ada', 'role': 'admin'})}.{_r('sig', 43, AN)}",
    "bearer": "Bearer " + _r("b", 40, AN),
    "db_url": f"postgresql://admin:{_r('db', 20, AN)}@db.internal:5432/appdb",
    "env_password": "DATABASE_PASSWORD=" + _r("pw", 18, AN),
    "env_json": '"client_secret": "' + _r("cs", 26, AN) + '"',
    "private_key": "-----BEGIN RSA PRIVATE KEY-----\n" + _r("pk", 120, AN) + "\n-----END RSA PRIVATE KEY-----",
    "unknown_format": _r("unk", 44, AN),
}

# The part of each secret that must never appear in any output.
SENSITIVE = {
    **{k: v for k, v in SECRETS.items() if k not in ("bearer", "db_url", "env_password", "env_json", "private_key")},
    "bearer": SECRETS["bearer"].split(" ", 1)[1],
    "db_url": SECRETS["db_url"].split(":")[2].split("@")[0],
    "env_password": SECRETS["env_password"].split("=", 1)[1],
    "env_json": SECRETS["env_json"].split('"')[3],
    "private_key": SECRETS["private_key"].split("\n")[1],
}

BENIGN = [
    "commit 1584fbe58d490339ca89e47f3d5377eca59e9c7b en la rama feat/facturacion-lote-erp",
    "worktree 55e1027f-655e-4077-96a7-3a058bb2fd8f en /home/ada/orca/workspaces/backend/calidad-leads",
    "Decidimos facturar por lote semanal en el ERP, sin reintentos automáticos.",
    "ver https://github.com/acme/backend/pull/4126 y src/app/facturacion/components/lote.component.ts",
    "el token de paginación se llama next_cursor y la autenticación la hace el middleware",
]

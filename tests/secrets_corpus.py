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

HEX = "0123456789abcdef"
_n = lambda seed, n=18: _r("shape-" + seed, n, AN)          # noqa: E731
_h = lambda seed, n=32: _r("shape-" + seed, n, HEX)         # noqa: E731

# Shapes found by an independent review: (text as it shows up in a session, the part that must not survive).
SHAPES = {
    "gitlab": ("glpat-" + _n("gl", 20),) * 2,
    "digitalocean": ("dop_v1_" + _h("do", 64),) * 2,
    "shopify": ("shpat_" + _h("sh"),) * 2,
    "mailgun": ("key-" + _h("mg"),) * 2,
    "sendgrid": (f"SG.{_n('sg1', 22)}.{_n('sg2', 43)}", _n("sg1", 22)),
    "docker_p": (f"docker login -u ada -p {_n('dkp')} registry.example", _n("dkp")),
    "redis_cli": (f"redis-cli -h cache -a {_n('rcl')} ping", _n("rcl")),
    "crypt_hash": (f"root:$6${_n('ch1', 8)}${_n('ch2', 40)}:19000:0:99999:7:::", _n("ch2", 40)),
    "age_key": ("AGE-SECRET-KEY-1" + _r("shape-age", 40, UP), _r("shape-age", 40, UP)),
    "clave": (f"clave: {_n('clv', 10)}9x", _n("clv", 10) + "9x"),
    "pass_short": (f"user ada / pass: {_n('psh', 10)}7k", _n("psh", 10) + "7k"),
    "url_slash": (f"postgres://app:pa/{_n('usl', 10)}+w0rd@db.internal:5432/prod", _n("usl", 10)),
    "symbols": (f"DB_PASSWORD=Xk9;{_n('sym', 10)}{{vL8]qR4", _n("sym", 10)),
    "braces": (f"password: {{Xy9${_n('brc', 10)}}}tail", _n("brc", 10)),
    "apikey_header": ("Authorization: ApiKey " + _h("akh", 16), _h("akh", 16)),
    "sqlcmd": (f"sqlcmd -S srv -U sa -P Str0ng{_n('sql', 8)}", _n("sql", 8)),
    "ldap": (f"ldapsearch -D cn=admin -w S3cret{_n('ldp', 8)}", _n("ldp", 8)),
    "hex37": ("global: " + _h("h37", 37), _h("h37", 37)),
    "hex_suffix": (f"mailer {_h('hsx')}-us12", _h("hsx")),
    "upper_digits": ("NRAK-" + _r("shape-nrak", 30, UP), _r("shape-nrak", 30, UP)),
    "env_word": ("DB_PASS=perrogatocasa", "perrogatocasa"),
    "env_short_word": ("export SMTP_PASSWORD=hunter", "hunter"),
    "sql_identified": ("ALTER USER 'root'@'localhost' IDENTIFIED BY 'N3w" + _n("sqli", 8) + "!';", _n("sqli", 8)),
    "contrasena": ("contrasena=Tr0" + _n("ctr", 8), _n("ctr", 8)),
    "login_p": (f"helm registry login ghcr.io -u ada -p S3c{_n('lgp', 8)}", _n("lgp", 8)),
    "curl_glued": (f"curl -uada:S3c{_n('cgl', 8)} https://api.example/x", _n("cgl", 8)),
    "keytool": (f"keytool -genkey -storepass Ch4{_n('ktl', 8)} -alias x", _n("ktl", 8)),
    "dollar_value": ("DB_PASSWORD=$up3r" + _n("dlr", 8) + "!", _n("dlr", 8)),
    "spoken_es": (f"la clave del wifi es {_n('wifi', 10)}4z", _n("wifi", 10) + "4z"),
    "arrow": (f"password -> {_n('arr', 10)}5m", _n("arr", 10) + "5m"),
    "labelled": (f"Password for ada@db: {_n('lbl', 10)}6n", _n("lbl", 10) + "6n"),
    "gh_pat": ("export GH_PAT=" + _n("ghpat", 20), _n("ghpat", 20)),
    "bare_hex32": ("usa " + _h("bh") + " en la cabecera", _h("bh")),
    "dsn": (f"https://{_h('dsn')}@o123456.ingest.example.io/42", _h("dsn")),
    "db_pass": ("DB_PASS=" + _n("dbp"), _n("dbp")),
    "encryption_key": ("ENCRYPTION_KEY=" + _n("enc"), _n("enc")),
    "master_key": ("MASTER_KEY: " + _n("mk"), _n("mk")),
    "passphrase": ("passphrase=" + _n("pp"), _n("pp")),
    "cli_password": ("docker login -u ada --password " + _n("cli"), _n("cli")),
    "sshpass": (f"sshpass -p '{_n('ssh')}' ssh ada@host", _n("ssh")),
    "mysql": (f"mysql -uroot -p{_n('my')} appdb", _n("my")),
    "curl_user": (f"curl -u admin:{_n('cu')} https://api.example/x", _n("cu")),
    "netrc": (f"machine api.example login ada password {_n('nrc')}", _n("nrc")),
    "table": (f"| password | {_n('tbl')} |", _n("tbl")),
    "spoken": (f"the password is {_n('spk')}", _n("spk")),
    "short": ("password: " + _n("sho", 3) + "7q", _n("sho", 3) + "7q"),
    "comma": (f"PASSWORD=ab,{_n('com')}", _n("com")),
    "apostrophe": (f'"password": "it\'s-{_n("apo")}"', _n("apo")),
    "spaces": (f'password="correct {_n("spa")} staple"', _n("spa")),
    "escaped_json": ('{\\"password\\":\\"' + _n("ej") + '\\"}', _n("ej")),
    "escaped_json_secret": ('{\\"client_secret\\": \\"' + _n("ejs") + '\\"}', _n("ejs")),
    "basic_auth": ("Authorization: Basic " + _n("ba", 12), _n("ba", 12)),
    "redis_no_user": (f"redis://:{_n('red')}@cache:6379/0", _n("red")),
    "oauth_code": (f"https://app.example/cb?code={_n('oc', 24)}&state=x", _n("oc", 24)),
    "sas_sig": (f"https://acct.blob.example/c/f?sv=2026&sig={_n('sas', 30)}", _n("sas", 30)),
    "pgp": (f"-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n{_n('pgp', 60)}\n={_n('pgp2', 4)}\n-----END PGP PRIVATE KEY BLOCK-----",
            _n("pgp", 60)),
    "hex_in_context": ("la clave es " + _h("hx"), _h("hx")),
    "uuid_in_context": (f"api key: {_h('u1', 8)}-{_h('u2', 4)}-{_h('u3', 4)}-{_h('u4', 4)}-{_h('u5', 12)}", _h("u5", 12)),
    "totp_seed": ("TOTP seed " + _r("shape-totp", 32, UP), _r("shape-totp", 32, UP)),
    "uuid_prefixed": (f"{_h('p1', 8)}-{_h('p2', 4)}-{_h('p3', 4)}-{_h('p4', 4)}-{_h('p5', 12)}{_n('p6', 25)}", _n("p6", 25)),
}
ALL_SENSITIVE = {**SENSITIVE, **{k: v[1] for k, v in SHAPES.items()}}

BENIGN += [
    "el password field del formulario no valida y el password reset falla; author: Ada Lovelace",
    "http://localhost:8080/ruta/usuario@dominio y https://example.com:8443/x?page=2&sort=asc",
    "mysql -P 3306 -h db.internal appdb y la primary key de la tabla es id",
    "getFacturacionLoteErpByCustomerId2 y FacturacionLoteErpComponentServiceImplV2Test fallan",
    "test_should_return_404_When_User_Is_Missing_V2 en src/main/java/com/acme/Facturacion/LoteErpV2ServiceImpl/Handler9",
    "rama feat/JIRA-1234-add-OAuth2-login-flow-for-mobile-app en /home/ada/orca/workspaces/backend/Facturacion-Lote-ERP-2024/src/Components",
    "pk_facturacionlotes2024customers y NotificacionesFacturacionLote.Models.FacturacionLoteErpComponentService",
    "primary_key: customer_id, foreign_key: order_id, sort_key=created_at, max_tokens: 100000, token_type: Bearer",
    "token: string; secret_ref: boolean; session_id: number; auth = useAuth(); dsn: postgres; Authorization: required",
    "PWD=/home/ada/proj y pwd: /home/ada/proj; first-pass: completed, second-pass: pending; el totp: obligatorio",
    "el commit de la API es 1584fbe58d490339ca89e47f3d5377eca59e9c7b y la cache key del build: 1584fbe58d490339ca89e47f3d5377eca59e9c7b",
    "token de sesión del workspace 55e1027f-655e-4077-96a7-3a058bb2fd8f",
    "MAX_TOKENS=4096 y SESSION_ID=$REQUEST_ID en el .env de ejemplo",
    "password = new_password; user.password = hashed_password; const token = accessToken; secret: jwtSecret",
    "password: &str, y pub password: Option<String>, y password: SecretStr",
    '{"key": "ArrowDown"} y <ListItem key="item1" /> y sort_key=createdAt',
    "TOKEN_URL=https://auth.example.com/oauth/token y SESSION_COOKIE_NAME=sessionid",
    'trace_id=9f86d081884c7d659a2feaa0c55ad015 y ETag: "9f86d081884c7d659a2feaa0c55ad015"',
    "| test_login | pass | 0.12s |",
    "image: nginx@sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    'checksum = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"',
    "md5sum: d41d8cd98f00b204e9800998ecf8427e  empty.txt",
    "fix token refresh, see 1584fbe58d490339ca89e47f3d5377eca59e9c7b",
    'password = os.environ["DB_PASSWORD"]',
    "const password = req.body.password; if (password==confirm) return",
    "password: user.password, secretKey: process.env.SECRET_KEY, api_key: apiKey, token = request.headers.authorization",
    'mysql --password="$MYSQL_PWD" -u root y luego psql -p 5432 -U ada',
    "we need to pass userId to the handler and pass req.body2 through validateInput",
    "contraseña: mínimo 8 caracteres; el secret: pendiente de rotar",
    "integrity sha512-Zq8LmN4pRt7vWx2yBc5dEf9gHjKq8LmN4pRt7vWx2yBc5dEf9gHjKq8LmN4pRt7vWx2yBc5dEf9gHjKq8LmN4pRt7vWx2w==",
]

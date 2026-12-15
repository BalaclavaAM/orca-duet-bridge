"""Test harness: a fake Orca binary, fake transcripts seeded with synthetic secrets,
and a real orca-bridge server subprocess the tests talk to over HTTP/MCP."""
from __future__ import annotations

import json
import os
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

ROOT = Path(tempfile.mkdtemp(prefix="orca-bridge-test-"))
DATA, FAKE, TRANS = ROOT / "data", ROOT / "fake", ROOT / "transcripts"
for d in (DATA, FAKE, TRANS / "-home-test-proj"):
    d.mkdir(parents=True)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


PORT = _free_port()
TOKEN = "test-token-" + "z" * 24
os.environ.update(
    ORCA_BRIDGE_DATA=str(DATA), ORCA_BRIDGE_ORCA_BIN=str(FAKE / "orca"), ORCA_BRIDGE_TRANSCRIPTS=str(TRANS),
    ORCA_BRIDGE_PORT=str(PORT), ORCA_BRIDGE_TOKEN=TOKEN, ORCA_BRIDGE_ORCA_TIMEOUT="1", ORCA_BRIDGE_STATE_CACHE="0",
    ORCA_BRIDGE_OWNER="Ada", ORCA_BRIDGE_INDEX_ROOTS="/home/test/orca/workspaces:/home/test/dev")

BIN = Path(os.environ.get("ORCA_BRIDGE_BIN_DIR", str(Path.home() / ".local/bin")))
SERVER_BIN, CTL_BIN = str(BIN / "orca-bridge"), str(BIN / "orca-bridge-ctl")


def run(*args, **kw):
    kw.setdefault("env", os.environ.copy())
    return subprocess.run(list(args), capture_output=True, text=True, **kw)


sys.path.insert(0, str(Path(__file__).parent))
from secrets_corpus import SECRETS, SHAPES  # noqa: E402

URL = f"http://127.0.0.1:{PORT}/mcp"

# Fake `orca`: logs every invocation; behaviour switched by the `mode` file.
(FAKE / "orca").write_text(f"""#!{sys.executable}
import sys, time, json, pathlib
d = pathlib.Path({str(FAKE)!r})
with open(d / "calls.log", "a") as f: f.write(json.dumps(sys.argv[1:]) + "\\n")
mode = (d / "mode").read_text().strip()
if mode == "fail": sys.exit(1)
if mode == "hang": time.sleep(30)
if mode == "garbage": print("<html>not json"); sys.exit(0)
print((d / "ps.json").read_text())
""")
os.chmod(FAKE / "orca", os.stat(FAKE / "orca").st_mode | stat.S_IEXEC)


def set_mode(mode: str) -> None:
    (FAKE / "mode").write_text(mode)


def calls() -> list[list[str]]:
    p = FAKE / "calls.log"
    return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []


def _seed() -> None:
    now = int(time.time() * 1000)
    leak = " ".join(SECRETS.values())
    ws = [{
        "repo": "backend", "displayName": "facturacion lote", "path": "/home/test/orca/workspaces/backend/fact",
        "branch": "refs/heads/feat/facturacion", "isMainWorktree": False, "isArchived": False, "unread": True,
        "workspaceStatus": "in-progress", "lastActivityAt": now - 600_000,
        "linkedPR": {"number": 4242, "state": "open", "title": f"feat: lote erp {SECRETS['github']}"},
        "agents": [{"agentType": "claude", "state": "working", "updatedAt": now - 60_000,
                    "conversationName": f"Deploy con {SECRETS['aws']}",
                    "lastAssistantMessage": f"Listo. Usé estas credenciales: {leak}"}],
    }, {
        "repo": "webapp", "displayName": "analitica", "path": "/home/test/orca/workspaces/webapp/analitica",
        "branch": "refs/heads/integ-sync", "isMainWorktree": False, "isArchived": False, "unread": False,
        "workspaceStatus": "in-progress", "lastActivityAt": now - 90_000_000, "linkedPR": None,
        "agents": [{"agentType": "claude", "state": "done", "updatedAt": now - 90_000_000,
                    "conversationName": "Revisión de analítica", "lastAssistantMessage": "Terminé la revisión."}],
    }]
    (FAKE / "ps.json").write_text(json.dumps({"ok": True, "result": {"worktrees": ws}}))
    ts = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime())
    lines = [{"type": "ai-title", "aiTitle": "Decisión sobre facturación por lote"}]
    for name, sec in SECRETS.items():
        lines.append({"type": "user", "cwd": "/home/test/orca/workspaces/backend/fact", "timestamp": ts,
                      "message": {"role": "user", "content": f"para facturacion usa la credencial {name}: {sec} y avisa"}})
    for i, (text, _) in enumerate(SHAPES.values()):
        lines.append({"type": "user", "cwd": "/home/test/orca/workspaces/backend/fact", "timestamp": ts,
                      "message": {"role": "user", "content": f"apunte de facturacion {i} para el despliegue:\n{text}\ny avisa"}})
    lines.append({"type": "assistant", "cwd": "/home/test/orca/workspaces/backend/fact", "timestamp": ts,
                  "message": {"role": "assistant", "content": [
                      {"type": "text", "text": "Decidimos facturar por lote semanal en el ERP, sin reintentos automáticos."},
                      {"type": "tool_use", "name": "Bash", "input": {"command": f"export K={SECRETS['openai']}"}}]}})
    lines.append({"type": "user", "timestamp": ts, "message": {"role": "user", "content": [
        {"type": "tool_result", "content": f"SALIDA_DE_HERRAMIENTA {leak}"}]}})
    lines.append({"type": "api-request-blob", "blob": f"facturacion {leak}"})
    (TRANS / "-home-test-proj" / "sess-1.jsonl").write_text("\n".join(json.dumps(x) for x in lines) + "\n")


_seed()
set_mode("ok")


class Server:
    proc: subprocess.Popen | None = None

    def start(self) -> None:
        self.proc = subprocess.Popen([SERVER_BIN, "serve"], env=os.environ.copy())
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", PORT), timeout=0.2).close()
                return
            except OSError:
                time.sleep(0.1)
        raise RuntimeError("server did not start")

    def kill(self) -> None:
        if self.proc:
            self.proc.send_signal(signal.SIGKILL)
            self.proc.wait()
            self.proc = None


@pytest.fixture(scope="session")
def server():
    assert run(SERVER_BIN, "index").returncode == 0
    assert run(SERVER_BIN, "snapshot").returncode == 0
    s = Server()
    s.start()
    yield s
    s.kill()


@pytest.fixture(autouse=True)
def _ok_mode():
    set_mode("ok")
    yield
    set_mode("ok")


async def call(tool: str, args: dict | None = None, token: str = TOKEN, url: str = URL) -> str:
    """Call a tool through the official MCP client; returns the text result."""
    import httpx2
    from mcp.client.client import Client
    from mcp.client.streamable_http import streamable_http_client
    async with httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"}, timeout=20) as http:
        async with Client(streamable_http_client(url, http_client=http)) as c:
            r = await c.call_tool(tool, args or {})
            return "\n".join(getattr(b, "text", "") for b in r.content)


# ---------------------------------------------------------------- cloud relay (run locally with wrangler dev)

RELAY_DIR = Path(__file__).parent.parent / "relay"
RELAY_PORT = _free_port()
RELAY_BASE = f"http://127.0.0.1:{RELAY_PORT}"
RELAY_URL = f"{RELAY_BASE}/mcp"
CONNECTOR_TOKEN = "connector-" + "c" * 30
AGENT_TOKEN = "agent-" + "a" * 30


def _node_bin() -> Path:
    """Directory holding `node`: the PATH if it is there, else the newest fnm install."""
    import shutil
    found = shutil.which("node")
    if found:
        return Path(found).parent
    return sorted((Path.home() / ".local/share/fnm/node-versions").glob("*/installation/bin"))[-1]


NODE_BIN = _node_bin()


def _healthy(base: str) -> bool:
    import urllib.request
    try:
        return urllib.request.urlopen(f"{base}/healthz", timeout=0.5).status == 200
    except Exception:
        return False


class Relay:
    proc: subprocess.Popen | None = None
    log = ROOT / "relay.log"

    def start(self) -> None:
        env = {**os.environ, "PATH": f"{NODE_BIN}:{os.environ['PATH']}", "WRANGLER_SEND_METRICS": "false", "CI": "1"}
        self.proc = subprocess.Popen(
            [str(RELAY_DIR / "node_modules/.bin/wrangler"), "dev", "--ip", "127.0.0.1", "--port", str(RELAY_PORT),
             "--inspector-port", str(_free_port()), "--persist-to", str(ROOT / "relay-state"),
             "--var", f"CONNECTOR_TOKEN:{CONNECTOR_TOKEN}", "--var", f"AGENT_TOKEN:{AGENT_TOKEN}", "--var", "OWNER:Ada",
             "--show-interactive-dev-session=false"],
            cwd=RELAY_DIR, env=env, stdout=open(self.log, "ab"), stderr=subprocess.STDOUT, start_new_session=True)
        for _ in range(300):
            if _healthy(RELAY_BASE):
                return
            time.sleep(0.1)
        raise RuntimeError("relay did not start:\n" + self.log.read_text()[-2000:])

    def kill(self) -> None:
        if self.proc:
            try:
                os.killpg(self.proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            self.proc.wait()
            self.proc = None
            for _ in range(50):
                if not _healthy(RELAY_BASE):
                    return
                time.sleep(0.1)


class Agent:
    """The laptop side: `orca-bridge relay`."""
    proc: subprocess.Popen | None = None

    def __init__(self, base: str = RELAY_BASE, token: str = AGENT_TOKEN) -> None:
        self.env = {**os.environ, "ORCA_BRIDGE_RELAY_URL": base, "ORCA_BRIDGE_RELAY_AGENT_TOKEN": token}

    def start(self) -> None:
        self.proc = subprocess.Popen([SERVER_BIN, "relay"], env=self.env, stderr=open(ROOT / "agent.log", "ab"))

    def kill(self) -> None:
        if self.proc:
            self.proc.send_signal(signal.SIGKILL)
            self.proc.wait()
            self.proc = None


@pytest.fixture(scope="session")
def relay(server):
    r = Relay()
    r.start()
    yield r
    r.kill()


@pytest.fixture(scope="session")
def agent(relay):
    a = Agent()
    yield a
    a.kill()


async def rcall(tool: str, args: dict | None = None, token: str = CONNECTOR_TOKEN) -> str:
    return await call(tool, args, token=token, url=RELAY_URL)

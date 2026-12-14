"""End-to-end check through the deployed relay, exactly the way Duet reaches it.

    uv run python tests/live_relay_check.py

It stops and starts the local agent service to simulate the laptop going away,
and leaves one test proposal rejected in the local queue. It launches nothing."""
from __future__ import annotations

import asyncio
import re
import sqlite3
import statistics
import subprocess
import time
from pathlib import Path

import httpx2
from mcp.client.client import Client
from mcp.client.streamable_http import streamable_http_client

DATA = Path.home() / ".local/share/orca-bridge"
BASE = (DATA / "relay.url").read_text().strip()
URL = f"{BASE}/mcp"
TOKEN = (DATA / "relay-connector.token").read_text().strip()
AGENT_TOKEN = (DATA / "relay-agent.token").read_text().strip()
LOCAL_TOKEN = (DATA / "token").read_text().strip()
CTL = str(Path.home() / ".local/bin/orca-bridge-ctl")
KNOWN = re.compile(
    r"sk-ant-[A-Za-z0-9_\-]{20,}|sk-proj-[A-Za-z0-9_\-]{20,}|gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,}"
    r"|AKIA[0-9A-Z]{16}|xox[abprs]-[0-9A-Za-z\-]{20,}|AIza[0-9A-Za-z_\-]{35}|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}|://[^\s/:@\[]{2,}:[^\s/@\[]{6,}@")


def service(action: str) -> None:
    subprocess.run(["systemctl", "--user", action, "orca-bridge-relay.service"], check=True)


def local_rows(title: str) -> list[tuple]:
    c = sqlite3.connect(DATA / "queue.db")
    try:
        return c.execute("SELECT id, status FROM proposals WHERE title = ?", (title,)).fetchall()
    finally:
        c.close()


async def main() -> None:
    outputs: list[str] = []
    async with httpx2.AsyncClient(timeout=20) as raw:
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
        hdr = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
        codes = [(await raw.post(URL, json=body, headers={**hdr, **({"Authorization": a} if a else {})})).status_code
                 for a in (None, "Bearer nope", f"Bearer {AGENT_TOKEN}", f"Bearer {LOCAL_TOKEN}")]
        print(f"Sin token / token falso / token del agente / token local -> {codes}")
        assert codes == [401, 401, 401, 401]

    async with httpx2.AsyncClient(headers={"Authorization": f"Bearer {TOKEN}"}, timeout=30) as http:
        async with Client(streamable_http_client(URL, http_client=http)) as c:
            async def call(tool: str, args: dict | None = None) -> str:
                out = (await c.call_tool(tool, args or {})).content[0].text
                outputs.append(out)
                return out

            async def wait_for(marker: str, timeout: float = 60) -> str:
                end = time.time() + timeout
                while time.time() < end:
                    out = await call("orca_now")
                    if marker in out:
                        return out
                    await asyncio.sleep(1)
                raise AssertionError(f"never saw {marker!r}")

            tools = sorted(t.name for t in (await c.list_tools()).tools)
            print(f"Herramientas: {tools}")
            assert len(tools) == 5

            # --- laptop on
            first = await wait_for("en vivo")
            names = re.findall(r"^- [^/]+ / (.+?) \[", first, re.M)[:3] or ["main"]
            lat: dict[str, list[float]] = {}
            plan = [("orca_now", {})] + [("orca_workspace", {"name": n}) for n in names] + [
                ("orca_history_search", {"query": q, "days": 90}) for q in ("facturacion", "token", "password", "secret")]
            for rnd in range(4):
                if rnd:
                    await asyncio.sleep(5.2)                       # cold path: local 5 s cache expired
                for tool, args in plan:
                    t = time.perf_counter()
                    await call(tool, args)
                    lat.setdefault(tool, []).append(time.perf_counter() - t)
            print("Latencia por la nube, portátil encendido (ms):")
            for tool, xs in lat.items():
                print(f"  {tool:22s} n={len(xs):2d}  mediana {statistics.median(xs)*1000:5.0f}  max {max(xs)*1000:5.0f}")
            worst_live = max(max(xs) for xs in lat.values())

            # --- laptop off
            title = f"Prueba de buzón {int(time.time())}"
            service("stop")
            try:
                off = await wait_for("ÚLTIMA FOTO", 30)
                t = time.perf_counter()
                await call("orca_now")
                print(f"Portátil apagado: responde la última foto en {(time.perf_counter()-t)*1000:.0f} ms -> «{off.splitlines()[0][:90]}…»")
                assert "ÚLTIMA FOTO" in await call("orca_workspace", {"name": names[0]})
                assert "solo vive en ese computador" in await call("orca_history_search", {"query": "facturacion"})
                args = {"title": title, "details": "Propuesta de prueba del chequeo en vivo; se rechaza sola.",
                        "idempotency_key": title}
                assert "Guardada en el buzón" in await call("orca_propose_task", args)
                assert "no se duplicó" in await call("orca_propose_task", args)
                assert title in await call("orca_proposals") and local_rows(title) == []
                print("Portátil apagado: la propuesta quedó en el buzón de la nube, una sola vez; nada llegó al portátil.")
            finally:
                service("start")

            # --- laptop back
            t = time.perf_counter()
            await wait_for("en vivo")
            end = time.time() + 20
            while time.time() < end and not local_rows(title):
                await asyncio.sleep(0.3)
            got = local_rows(title)
            print(f"Portátil de vuelta: en vivo otra vez en {time.perf_counter()-t:.1f} s; la propuesta llegó a la cola local -> {[s for _, s in got]}")
            assert len(got) == 1 and got[0][1] == "pending"
            service("restart")
            await wait_for("en vivo")
            assert len(local_rows(title)) == 1, "duplicated after reconnect"
            subprocess.run([CTL, "reject", got[0][0]], check=True, capture_output=True)
            assert local_rows(title)[0][1] == "rejected"
            print("Reconexión extra: sin duplicados. Propuesta de prueba rechazada.")

    blob = "\n".join(outputs).replace("[REDACTED:url-credentials]@", "")
    print(f"\nRespuestas: {len(outputs)} · mayor {max(map(len, outputs))} caracteres · credenciales reconocibles: {len(KNOWN.findall(blob))}")
    assert not KNOWN.findall(blob)
    assert worst_live < 1.0, f"lectura en vivo más lenta: {worst_live:.2f}s"
    print("OK")


asyncio.run(main())

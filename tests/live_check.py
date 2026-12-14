"""Live check against the installed service and the real Orca. Read-only:
it calls only the read tools and never proposes anything.

    uv run python tests/live_check.py
"""
from __future__ import annotations

import asyncio
import re
import statistics
import subprocess
import time
from pathlib import Path

import httpx2
from mcp.client.client import Client
from mcp.client.streamable_http import streamable_http_client

URL = "http://127.0.0.1:8765/mcp"
DATA = Path.home() / ".local/share/orca-bridge"
TOKEN = subprocess.run([str(Path.home() / ".local/bin/orca-bridge"), "token"], capture_output=True, text=True).stdout.strip()

# Independent detector (not the bridge's own patterns): well-known credential shapes.
KNOWN = re.compile(
    rb"sk-ant-[A-Za-z0-9_\-]{20,}|sk-proj-[A-Za-z0-9_\-]{20,}|gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,}"
    rb"|AKIA[0-9A-Z]{16}|xox[abprs]-[0-9A-Za-z\-]{20,}|AIza[0-9A-Za-z_\-]{35}|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    rb"|eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}|://[^\s/:@]{2,}:[^\s/@\[]{6,}@")


async def main() -> None:
    lat: dict[str, list[float]] = {}
    outputs: list[str] = []
    async with httpx2.AsyncClient(headers={"Authorization": f"Bearer {TOKEN}"}, timeout=30) as http:
        async with Client(streamable_http_client(URL, http_client=http)) as c:
            first = (await c.call_tool("orca_now", {})).content[0].text
            names = re.findall(r"^- [^/]+ / (.+?) \[", first, re.M)[:4] or ["main"]
            plan = [("orca_now", {})] + [("orca_workspace", {"name": n}) for n in names] + [
                ("orca_history_search", {"query": q, "days": 90}) for q in
                ("facturacion", "token", "password", "api key", "deploy", "secret", "bearer", "DATABASE_URL")] + [
                ("orca_proposals", {})]
            for rnd in range(6):
                for tool, args in plan:
                    if rnd % 2 == 0 and tool in ("orca_now", "orca_workspace"):
                        await asyncio.sleep(5.2 if tool == "orca_now" else 0)   # let the 5 s cache expire: cold path
                    t = time.perf_counter()
                    r = await c.call_tool(tool, args)
                    lat.setdefault(tool, []).append(time.perf_counter() - t)
                    outputs.append(r.content[0].text)
    print("Latencia en vivo contra Orca real (ms):")
    worst = 0.0
    for tool, xs in lat.items():
        worst = max(worst, max(xs))
        print(f"  {tool:22s} n={len(xs):2d}  mediana {statistics.median(xs)*1000:6.0f}  max {max(xs)*1000:6.0f}")
    blob = "\n".join(outputs).encode().replace(b"[REDACTED:url-credentials]@", b"")
    at_rest = b"".join(p.read_bytes() for p in DATA.iterdir() if p.is_file() and p.name not in ("token", "index.lock"))
    redactions = at_rest.count(b"[REDACTED")
    at_rest = at_rest.replace(b"[REDACTED:url-credentials]@", b"")      # our own marker is not a credential
    print(f"\nRespuestas: {len(outputs)} · mayor respuesta {max(len(o) for o in outputs)} caracteres")
    print(f"Credenciales con forma conocida en las respuestas:      {len(KNOWN.findall(blob))}")
    print(f"Credenciales con forma conocida en los datos en reposo: {len(KNOWN.findall(at_rest))}")
    print(f"Marcas [REDACTED] en el índice (secretos reales atrapados): {redactions}")
    assert worst < 1.0, f"lectura más lenta: {worst:.2f}s"
    assert not KNOWN.findall(blob) and not KNOWN.findall(at_rest)
    print("\nOK: todas las lecturas < 1 s y ninguna credencial reconocible fuera del filtro.")


asyncio.run(main())

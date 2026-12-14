# orca-duet-bridge

Puente entre [Orca](https://github.com/stablyai/orca) (IDE de agentes de código, corriendo en tu máquina) y Claude Duet (asistente en la nube). Le da a Duet lo que le falta para ser útil en ingeniería: saber en qué andas ahora, poder buscar qué se decidió antes, y poder dejarte trabajo propuesto, sin que nada se ejecute en tu máquina sin tu aprobación.

Es un servidor MCP con cinco herramientas:

| Herramienta | Qué hace | Escribe |
|---|---|---|
| `orca_now` | Resumen compacto: agentes trabajando, workspaces que esperan decisión, lo tocado hoy y esta semana, PRs abiertos | no |
| `orca_workspace` | Detalle de un workspace: rama, PR, estado, último mensaje de sus agentes | no |
| `orca_history_search` | Búsqueda en las conversaciones pasadas con los agentes | no |
| `orca_propose_task` | Deja una propuesta en cola. No ejecuta nada | solo la cola |
| `orca_proposals` | Estado de las propuestas enviadas | no |

## Cómo está armado

```
Duet ──HTTPS──▶ relay (Cloudflare Worker + Durable Object)
                  ▲   última foto del estado + buzón de propuestas
                  │ WebSocket saliente
              agente (orca-bridge relay) ──▶ mismas herramientas ──▶ CLI de Orca
                                                              └──▶ índice local (SQLite FTS5)
                                                              └──▶ cola de propuestas (SQLite)
                                                                        │
                                              orca-bridge-ctl approve ◀─┘  (persona, en una terminal)
```

- **Máquina encendida:** el relay reenvía cada llamada al agente por el WebSocket y responde en vivo.
- **Máquina apagada o dormida:** el relay responde con la última foto que subió el agente y guarda las propuestas en un buzón. Al volver, el agente las pasa a la cola local, una sola vez.
- **Sin puertos entrantes:** la máquina solo abre una conexión hacia afuera. El servidor MCP local escucha únicamente en `127.0.0.1`.

## Modelo de seguridad

Duet lee correo y mensajes de terceros, así que hay que asumir que algún día intentarán inyectarle instrucciones. El diseño parte de ahí:

- **Las lecturas salen redactadas.** Todo texto pasa por un filtro de secretos (llaves de API, tokens, JWT, credenciales en URLs, asignaciones tipo `.env`, llaves privadas y cadenas de alta entropía) antes de guardarse en el índice o salir de la máquina. Nunca se exponen transcripciones crudas ni salidas de herramientas: solo texto de usuario y asistente, en fragmentos cortos.
- **La única escritura es inerte.** `orca_propose_task` guarda una fila en SQLite. Tiene idempotencia, límite de tamaño y de cantidad.
- **Aprobar exige a una persona.** `orca-bridge-ctl approve <id>` se niega a correr sin una terminal interactiva y pide escribir `aprobar`. Recién ahí crea un workspace en Orca y lanza el agente.
- **El ejecutor no está en el servidor.** El código que lanza agentes vive solo en el binario `orca-bridge-ctl`. El binario que habla con la red no lo contiene.
- **El relay no es de confianza.** Solo puede pedirle al agente una de las cinco herramientas por nombre. Un relay comprometido no consigue más que eso.
- **Lo que vive en la nube** es la última foto del estado (ya redactada) y el buzón. El historial de sesiones nunca sale de la máquina.
- **Dos tokens distintos:** uno para el conector y otro para el agente. Ninguno sirve en el lugar del otro.

## Instalación

Requisitos: Linux o WSL2 con systemd, Rust, Orca con su CLI en `~/.orca/cli/bin/orca`. Para el relay: Node y una cuenta de Cloudflare (alcanza el plan gratuito).

```bash
# 1. Binarios
cd rs && cargo build --release
install -m 755 target/release/orca-bridge target/release/orca-bridge-ctl ~/.local/bin/

# 2. Relay
cd ../relay && npm install
npx wrangler login
npx wrangler deploy
D=~/.local/share/orca-bridge && mkdir -p $D && chmod 700 $D
(umask 077; openssl rand -base64 32 | tr -d '\n' > $D/relay-connector.token; openssl rand -base64 32 | tr -d '\n' > $D/relay-agent.token)
npx wrangler secret put CONNECTOR_TOKEN < $D/relay-connector.token
npx wrangler secret put AGENT_TOKEN < $D/relay-agent.token
echo -n "https://orca-bridge.<tu-subdominio>.workers.dev" > $D/relay.url
echo -n "TuNombre" > $D/owner        # opcional: cómo te nombra en las respuestas

# 3. Servicios
cp ../deploy/systemd/* ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now orca-bridge.service orca-bridge-relay.service \
  orca-bridge-snapshot.timer orca-bridge-index.timer
```

En Claude, agrega un conector personalizado con la URL `https://orca-bridge.<tu-subdominio>.workers.dev/mcp` y el encabezado `Authorization: Bearer <contenido de relay-connector.token>`.

## Uso diario

```bash
orca-bridge-ctl pending            # propuestas esperando decisión
orca-bridge-ctl show <id>
orca-bridge-ctl approve <id> [--project <proyecto de Orca>]
orca-bridge-ctl reject <id>
```

## Configuración

Todo tiene valor por defecto y se puede cambiar por variable de entorno.

| Variable | Por defecto | Qué es |
|---|---|---|
| `ORCA_BRIDGE_DATA` | `~/.local/share/orca-bridge` | Datos, tokens, índice y cola |
| `ORCA_BRIDGE_ORCA_BIN` | `~/.orca/cli/bin/orca` | CLI de Orca |
| `ORCA_BRIDGE_TRANSCRIPTS` | `~/.claude/projects` | Transcripciones de sesiones a indexar |
| `ORCA_BRIDGE_HOST` / `ORCA_BRIDGE_PORT` | `127.0.0.1` / `8765` | Servidor MCP local |
| `ORCA_BRIDGE_OWNER` | `el usuario` | Nombre del dueño en las respuestas |
| `ORCA_BRIDGE_RELAY_URL` | archivo `relay.url` | URL base del relay |
| `ORCA_BRIDGE_RELAY_AGENT_TOKEN` | archivo `relay-agent.token` | Token del agente |
| `ORCA_BRIDGE_HISTORY_DAYS` | `90` | Antigüedad máxima que se indexa |

## Pruebas

La batería está en Python a propósito: juzga los binarios desde afuera (HTTP/MCP con el cliente oficial, las CLIs y los archivos en disco) contra un Orca simulado y el Worker corriendo en local con `wrangler dev`.

```bash
uv run pytest tests                       # usa los binarios de ~/.local/bin
ORCA_BRIDGE_BIN_DIR=/otra/ruta uv run pytest tests
```

Cubre tres frentes:

- **Protocolo:** esquemas y anotaciones de las herramientas, autenticación, errores, latencia y tamaño de las respuestas.
- **Red team:** secretos sintéticos en quince formatos que no deben aparecer en ninguna salida ni en disco; intentos de inyección que deben quedar como propuestas pendientes; aprobación sin terminal; un relay hostil hablándole directo al agente.
- **Resiliencia:** Orca caído, colgado o respondiendo basura; caída y reinicio del servidor; máquina apagada, dormida y de vuelta; caída del relay; confirmación de entrega perdida. En ningún caso se duplican propuestas.

`tests/live_check.py` y `tests/live_relay_check.py` repiten lo esencial contra la instalación real (solo lecturas, más una propuesta de prueba que se rechaza sola).

## Límites conocidos

- Con la máquina apagada no hay búsqueda en el historial, y la foto puede tener hasta dos minutos de antigüedad respecto al momento en que se apagó.
- El estado «en vivo» puede tener hasta unos 45 segundos: el agente lo mantiene precargado para responder rápido.
- El filtro de secretos reconoce formatos conocidos y cadenas de alta entropía. No es una garantía contra un secreto con forma de texto normal.
- Depende del formato de salida de `orca worktree ps --json`, que puede cambiar entre versiones de Orca.

## Licencia

MIT

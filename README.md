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

- **Las lecturas salen filtradas.** Todo texto pasa por un filtro antes de guardarse en el índice o salir de la máquina. El filtro quita formatos conocidos de credenciales (llaves de API de varios proveedores, tokens, JWT, credenciales en URLs y en argumentos de comandos, asignaciones tipo `.env`, llaves privadas) y cadenas de alta entropía. También quita caracteres de control e invisibles y deja cada valor en una sola línea, para que un título o un mensaje no pueda hacerse pasar por otra parte de la respuesta. **No es una garantía:** una contraseña que parece una palabra normal, o un formato que el filtro no conoce, pasa. Ver «Límites conocidos».
- **El historial indexa solo conversación.** Texto de usuario y asistente de las sesiones que corrieron en las carpetas configuradas (por defecto, los workspaces de Orca). No entran llamadas ni salidas de herramientas, salidas de comandos del modo `!`, ni resúmenes de compactación.
- **La única escritura es inerte.** `orca_propose_task` guarda una fila en SQLite, sin caracteres de control, con idempotencia y con límite de tamaño y de cantidad.
- **Aprobar exige a una persona y muestra lo que se va a ejecutar.** `orca-bridge-ctl approve <id> --project <repo>` se niega a correr sin una terminal interactiva o desde una sesión de agente, muestra la propuesta paginada (hay que pasar por todas las páginas) y pide escribir `aprobar`. Cada fila de texto de la propuesta lleva un margen numerado que el texto no puede imitar y se corta al ancho real de la terminal, para que nada se salga de la pantalla sin haberse visto; por eso exige una terminal de al menos 60 columnas por 16 filas. El repositorio lo elige quien aprueba, no la propuesta. El texto llega al agente entre dos marcas aleatorias que se generan en ese momento, así que la descripción no puede «cerrar» el bloque y seguir hablando como si fuera el sistema.
- **El ejecutor no está en el servidor.** El código que lanza agentes vive solo en el binario `orca-bridge-ctl`. El binario que habla con la red no lo contiene.
- **El relay no es de confianza.** Solo puede pedirle al agente una de las cinco herramientas por nombre, con un tope de llamadas simultáneas y por minuto. Un relay comprometido no consigue más que eso.
- **Lo que Duet cree sobre el servidor es fijo.** La lista de herramientas y las instrucciones se empaquetan con el Worker al desplegar (`relay/src/manifest.json`). La conexión del portátil no puede cambiarlas.
- **Lo que vive en la nube** es la última foto del estado (ya filtrada) y el buzón. El historial se queda en la máquina, pero sus fragmentos sí salen como respuesta cuando Duet busca: quien tenga el token del conector puede consultarlo.
- **Dos tokens distintos:** uno para el conector y otro para el agente. Ninguno sirve en el lugar del otro. El del agente equivale a ser el portátil: quien lo tenga puede responder las consultas de Duet con lo que quiera y leer el buzón.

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
npx wrangler secret put OWNER       # tu nombre, como quieres que aparezca en las respuestas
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
orca-bridge-ctl take <id>          # la saca de pendientes para trabajarla a mano; no lanza nada
orca-bridge-ctl approve <id> --project <proyecto de Orca>
orca-bridge-ctl reject <id>
```

### Desde Claude Code

`skills/buzon-duet/SKILL.md` es una skill para decirle a Claude Code «revisa lo que propuso Duet»: lista y lee las propuestas tratándolas como datos, te las resume y, si se lo pides, toma una (`take`) para trabajarla en esa misma sesión. No aprueba ni lanza agentes. Cópiala a `~/.claude/skills/buzon-duet/`.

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
| `ORCA_BRIDGE_INDEX_ROOTS` | archivo `index.roots` | Carpetas cuyas sesiones se indexan (separadas por `:`; en el archivo, una por línea). Sin configurar: solo las que están bajo `~/orca/workspaces/` |

## Pruebas

La batería está en Python a propósito: juzga los binarios desde afuera (HTTP/MCP con el cliente oficial, las CLIs y los archivos en disco) contra un Orca simulado y el Worker corriendo en local con `wrangler dev`.

```bash
uv run pytest tests                       # usa los binarios de ~/.local/bin
ORCA_BRIDGE_BIN_DIR=/otra/ruta uv run pytest tests
```

Cubre tres frentes:

- **Protocolo:** esquemas y anotaciones de las herramientas, autenticación, errores, latencia y tamaño de las respuestas.
- **Red team:** secretos sintéticos en casi cincuenta formas que no deben aparecer en ninguna salida ni en disco; intentos de inyección que deben quedar como propuestas pendientes; secuencias de escape de terminal que intentan falsificar la pantalla de aprobación (lo que recibe el agente tiene que haber estado en pantalla); una descripción que intenta cerrar el bloque del prompt; campos de Orca y títulos que intentan salirse de la cita; aprobación sin terminal, sin proyecto o desde una sesión de agente; quien tiene el token del agente intentando cambiar las instrucciones; un relay hostil hablándole directo al agente e inundándolo.
- **Resiliencia:** Orca caído, colgado o respondiendo basura; caída y reinicio del servidor; máquina apagada, dormida y de vuelta; caída del relay; confirmación de entrega perdida. En ningún caso se duplican propuestas.

`tests/live_check.py` y `tests/live_relay_check.py` repiten lo esencial contra la instalación real (solo lecturas, más una propuesta de prueba que se rechaza sola).

## Límites conocidos

- Con la máquina apagada no hay búsqueda en el historial, y la foto puede tener hasta dos minutos de antigüedad respecto al momento en que se apagó.
- El estado «en vivo» puede tener hasta unos 45 segundos: el agente lo mantiene precargado para responder rápido.
- **El filtro de secretos es una red, no una pared.** Reconoce formatos conocidos, nombres que huelen a credencial y cadenas de alta entropía. Se le escapan, entre otros: una contraseña con forma de palabra o frase normal, un hexadecimal suelto de 40 caracteres o menos sin una palabra como «clave» o «token» cerca (se confunde con un hash de git), un secreto en base64 partido en renglones cortos, y cualquier formato de proveedor que no esté en la lista. Lo que no quieras que llegue a Duet, no lo pegues en una sesión.
- La pantalla de aprobación se probó en `tmux`. No se probó cómo dibujan otros emuladores el texto de derecha a izquierda ni los caracteres de ancho ambiguo.
- **La exigencia de terminal no prueba que haya una persona.** Frena tuberías, scripts y sesiones de agente que se identifican como tales, pero un programa que ya corre con tu usuario puede abrir su propia pseudo-terminal. Nada que corra como tú queda aislado de ti.
- El texto de las sesiones y de los mensajes de los agentes llega a Duet marcado como cita, en una línea y sin caracteres de control, pero sigue siendo texto que alguien más pudo escribir. Duet puede equivocarse y tomarlo como instrucción; por eso lo único que puede hacer de vuelta es proponer.
- Las peticiones sin token también cuentan contra la cuota del plan gratuito de Workers. Quien conozca la URL del relay puede agotarla; no la publiques.
- Depende del formato de salida de `orca worktree ps --json`, que puede cambiar entre versiones de Orca.

## Licencia

MIT

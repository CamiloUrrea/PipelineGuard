# Revisión local (`pipelineguard check`)

`pipelineguard check` revisa un proyecto en el equipo de quien lo desarrolla,
antes de publicarlo. Usa los mismos escáneres que la Action y agrega lo que en CI
no existe: el trabajo que todavía no está en un commit.

```sh
pipelineguard check              # resultado para leer en la terminal
pipelineguard check --for-agent  # instrucciones para un agente de código
pipelineguard check --offline    # sin internet
```

Se puede ejecutar desde cualquier carpeta del repositorio. Lee el
`.pipelineguard.yml` de la raíz (`scanners`, `fail_threshold` e `ignore_paths`).

`ignore_paths` se aplica desde `v1.2.0` (hasta `v1.1.1` se aceptaba y no hacía
nada, así que un archivo que ya lo tenía puede empezar a ocultar hallazgos). Se
usa en las claves del historial y de los cambios sin commit, en los archivos
sensibles, en las dependencias y en los avisos de dependencias sin archivo de
versiones fijas. El resultado dice cuántos hallazgos ocultó (`Se ignoraron N
hallazgo(s) por ignore_paths.`, tanto en el texto como en `--for-agent`), y un
área cuyos únicos hallazgos se ignoraron no aparece como "REVISADO, SIN
PROBLEMAS". Las reglas están en `docs/config.md`.

Desde `v1.3.0`, lo que ya revisaste y aceptaste con `pipelineguard accept` (ver
`docs/accept.md`) no aparece, pero se cuenta: `ℹ N hallazgo(s) aceptado(s) en
.pipelineguard-accepted.yml.`, en el texto y en `--for-agent`. Cada problema
muestra su `ID: pg-…` bajo el título, que es lo que recibe `accept`. Si una
aceptación venció, sus hallazgos vuelven y una línea lo dice. Un archivo de
aceptados inválido termina con código `2`. El archivo se busca junto al
`.pipelineguard.yml`, o sea en la raíz del repositorio. Un área cuyos únicos
hallazgos se aceptaron no aparece como "REVISADO, SIN PROBLEMAS".

## Qué revisa

| Área | Cómo |
|---|---|
| Claves en el historial | `gitleaks detect`, igual que la Action |
| Claves sin commit | `gitleaks git --pre-commit`: cambios preparados, sin preparar y archivos nuevos |
| Archivos `.env` y de claves | Lista de archivos de git: `.env*`, `.dev.vars*`, `id_rsa`, `.p12`, `.pfx`, `.jks`, `.keystore` |
| Dependencias | `trivy fs`, y archivos de versiones que faltan (p. ej. `package.json` sin lockfile) |
| Claves en variables públicas del navegador (desde `v1.3.0`) | Nombres como `NEXT_PUBLIC_OPENAI_API_KEY` en el código y en archivos `.env*` |

Un archivo ignorado por git, como un `.env` en `.gitignore`, no se revisa: es el
lugar correcto para una clave. Los ejemplos (`.env.example`, `.env.sample`…)
tampoco se marcan como archivos sensibles.

## Claves privadas en variables públicas del navegador

Desde `v1.3.0`. Los frameworks de frontend copian al JavaScript que descarga el
visitante toda variable con un prefijo público (`NEXT_PUBLIC_`, `VITE_`,
`EXPO_PUBLIC_`, `REACT_APP_`, `GATSBY_`, `NUXT_PUBLIC_`, `VUE_APP_`, `PUBLIC_`).
Si el nombre es el de una clave privada, la clave queda publicada **aunque `.env`
esté en `.gitignore`**. Es un error frecuente en código escrito con IA.

Cada variable es un problema `CRÍTICO`, con todos los archivos y líneas donde
aparece: primero el código y después los archivos `.env*`.

**Qué se detecta.** Un nombre con prefijo público que, sin el prefijo, termina en
`SECRET`, `SECRET_KEY`, `PRIVATE_KEY`, `SERVICE_ROLE_KEY`, `PASSWORD`, `AUTH_TOKEN`
y similares; es o termina en `DATABASE_URL`, `POSTGRES_URL`, `MONGODB_URI`,
`REDIS_URL`; o menciona un servicio que solo da claves de servidor (OpenAI,
Anthropic, Gemini, Groq, Resend, SendGrid…) y termina en `KEY` o `TOKEN`.
Se leen:

- Código (`.js .jsx .ts .tsx .mjs .cjs .mts .cts .vue .svelte .astro`): solo lo
  que realmente lee del entorno (`process.env.X`, `process.env["X"]`,
  `import.meta.env.X`, `const { X } = import.meta.env`, y en SvelteKit lo que se
  importa de `$env/static/public` o se lee con `env.X` desde `$env/dynamic/public`).
  Los comentarios y los textos que solo mencionan el nombre no cuentan.
- Archivos `.env` y `.env.*` (incluido `.env.example`, que documenta lo que usa la
  app) que git ve. De cada línea solo se extrae el nombre: el valor no se guarda.

**Qué no se marca, a propósito.** Claves públicas por diseño (`…_ANON_KEY`,
`…_PUBLISHABLE_KEY`, `…_SITE_KEY`, la clave web de Firebase, DSN de Sentry,
`VITE_API_KEY`, `VITE_MAPBOX_TOKEN`…), nombres que contienen los segmentos `ANON`,
`PUBLISHABLE`, `PUBLIC` o `SITE`, y variables sin prefijo público
(`OPENAI_API_KEY` en el servidor es lo correcto). También se omiten
`node_modules`, `dist`, `build`, `out`, `.next`, `.nuxt`, `.svelte-kit`, `vendor`,
`__tests__`, `*.test.*`, `*.spec.*` y `*.min.js`, los archivos de más de 1 MiB
(se avisa en "No se pudo revisar"), y los enlaces simbólicos. Ante la duda no se
avisa: un falso positivo cuesta más que un acierto perdido.

**Límites.** Se detecta por el **nombre**: PipelineGuard no lee el valor, así que
puede avisar de una variable que en realidad no es secreta. Para ocultarla
acéptala con `pipelineguard accept <ID> --reason "..."` (solo ese archivo; la misma
variable en otro archivo se sigue mostrando) o cambia el nombre. No ve prefijos propios (como `envPrefix` de
Vite) ni lecturas indirectas (`const e = process.env; e.NEXT_PUBLIC_X`, o un nombre
armado con texto). El área solo aparece como "revisada" si había archivos de
código o `.env*` y todos se leyeron; en un proyecto sin ellos (Go, Python…) no se
dice nada.

## Códigos de salida

| Código | Significado |
|---|---|
| `0` | Nada alcanza `fail_threshold`. Puede haber cosas que conviene revisar. |
| `1` | Algo alcanza `fail_threshold` (por defecto, `CRITICAL`: cualquier clave). |
| `2` | Algún paso falló, así que la revisión está incompleta. Se muestra igual lo que sí se revisó. |

A diferencia del comando raíz, **no** depende de `enforce`: esa opción decide si
falla el CI, y aquí el `1` es lo que permite reaccionar a un hook o a un agente.

stdout contiene solo el resultado; el progreso y los errores van a stderr.

## "No se pudo revisar"

Cada área es independiente: si falta trivy, las claves se revisan igual. Un área
solo aparece como "revisada, sin problemas" si se revisó completa. Los límites
conocidos (clon superficial, escáner desactivado, dependencias sin lockfile) se
listan sin cambiar el código de salida. Un fallo sale con `2`.

## Lo que `check` no revisa

Se dice aquí y, en lo que se puede saber, en el propio reporte:

- **Submódulos.** git solo guarda de ellos un id de commit, así que su contenido
  no se revisa. Si hay, "No se pudo revisar" nombra hasta 3 y dice que ejecutes
  `pipelineguard check` dentro de cada uno. No aparecen si `ignore_paths` los
  cubre todos.
- **Archivos binarios**, y eso incluye texto guardado como UTF-16 (PowerShell 5
  lo hace con `>`): gitleaks no ve claves dentro de ellos.
- **Mensajes de commit ni de etiquetas (tags)**: solo se revisa el contenido de
  los archivos.
- **Un `.gitleaks.toml` sin reglas** (por ejemplo, solo `[allowlist]`) hace que
  gitleaks no busque nada. `check` lo marca como fallo, con `[extend]` y
  `useDefault = true` como arreglo (ver `docs/scanners.md`).
- **`.gitattributes`**: se ignora para gitleaks (git 2.43 o más; ver
  `docs/scanners.md` por sus límites).

Fuera de un repositorio, o dentro de `.git` o de uno bare, `check` dice solo eso
con nuestras palabras; cualquier otro error de git (por ejemplo "dubious
ownership") conserva el detalle, porque lo necesitas.

## Privacidad

- El código no sale del equipo.
- gitleaks corre con `--redact`: ni la salida ni los archivos temporales
  contienen el valor de una clave.
- trivy puede descargar su base de vulnerabilidades. `--offline` lo evita, y falla
  si no hay una base descargada. Su telemetría y su aviso de versiones van
  desactivados siempre.

## Diseño

- `internal/check/check.go` — ejecuta las áreas y decide qué bloquea.
- `internal/check/items.go` — convierte hallazgos en problemas explicados. Agrupa
  las claves por archivo y tipo, y las vulnerabilidades por dependencia: una sola
  actualización las resuelve. Si la dependencia es indirecta, el arreglo señala cuál
  de las tuyas la trae.
- `internal/check/browser.go` — claves privadas en variables públicas: lector de
  archivos acotado (sin enlaces simbólicos, máximo 1 MiB), lectura de nombres y
  reglas de nombres. El lector se inyecta (`Scanners.ReadFile`).
- `internal/check/render.go` — salida para terminal y para agentes.
- `internal/accept` — archivo de hallazgos aceptados (ver `docs/accept.md`).
  `check.RunWithAccepted` recibe el `*accept.Set` ya cargado y lo aplica hallazgo
  por hallazgo, antes de agrupar. `Item.Keys` e `Item.ID` salen de ahí.
- `cmd/pipelineguard/check.go` — flags y códigos de salida; `accept.go` repite esta
  misma revisión (`project.review`) para el comando `accept`.

**Archivos nuevos sin tocar el índice.** `git diff` no muestra archivos sin
seguimiento. `gitrepo.WorktreeIndex` copia el índice a un archivo temporal y los
marca ahí con `git add --intent-to-add`, así que un solo diff cubre todo y respeta
`.gitignore`. El índice real no se modifica.

**Avisos CRLF.** git avisa por stderr cuando va a convertir finales de línea, y
gitleaks deja de escanear en cuanto git escribe algo ahí. Por eso gitleaks corre
con `core.safecrlf=false`.

**Texto del repositorio.** Los nombres de archivo y de paquete se limpian de
saltos de línea y caracteres de control antes de mostrarlos, para que no puedan
alterar la terminal ni las instrucciones para el agente.

## Cómo correr los tests

```sh
go test ./internal/check/...
go test -tags integration ./cmd/pipelineguard/   # con gitleaks y trivy reales
```

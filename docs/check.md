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

## Qué revisa

| Área | Cómo |
|---|---|
| Claves en el historial | `gitleaks detect`, igual que la Action |
| Claves sin commit | `gitleaks git --pre-commit`: cambios preparados, sin preparar y archivos nuevos |
| Archivos `.env` y de claves | Lista de archivos de git: `.env*`, `.dev.vars*`, `id_rsa`, `.p12`, `.pfx`, `.jks`, `.keystore` |
| Dependencias | `trivy fs`, y archivos de versiones que faltan (p. ej. `package.json` sin lockfile) |

Un archivo ignorado por git, como un `.env` en `.gitignore`, no se revisa: es el
lugar correcto para una clave. Los ejemplos (`.env.example`, `.env.sample`…)
tampoco se marcan como archivos sensibles.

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
- `internal/check/render.go` — salida para terminal y para agentes.
- `cmd/pipelineguard/check.go` — flags y códigos de salida.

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

# Ejecución real de escáneres (`internal/scanners`)

El paquete `internal/scanners` contiene las implementaciones **reales** de
`orchestrator.ScannerFunc` (`func() ([]byte, error)`):

```go
func RunGitleaks() ([]byte, error)
func RunTrivy()    ([]byte, error)
```

Localizan el binario en `PATH`, lo ejecutan contra el directorio actual y
devuelven los bytes crudos del reporte JSON, listos para `parsers.ParseGitleaks`
/ `parsers.ParseTrivy`.

## Patrón: archivo temporal para el reporte

Cada función:

1. **Verifica que el binario exista** con `exec.LookPath`. Si no está, devuelve
   un error accionable, no un error crudo de Go:
   `"gitleaks no encontrado en PATH: instálalo desde https://github.com/gitleaks/gitleaks"`.
2. **Reserva un archivo temporal** con `os.CreateTemp` (`pipelineguard-<tool>-*.json`)
   y cierra el descriptor: el escáner lo abrirá por nombre.
   `defer os.Remove(...)` garantiza que se borra pase lo que pase.
3. **Ejecuta el binario** con `exec.CommandContext` bajo un
   `context.WithTimeout(scanTimeout)` (ver "Timeout" abajo), apuntando su
   reporte a ese archivo (`--report-path` en gitleaks, `--output` en trivy), y
   captura `stderr` para incluirlo en el mensaje de error si algo falla.
4. Lee el archivo temporal y, si no hubo fallo real, devuelve sus bytes.

Escribir a un archivo es **más confiable que capturar `stdout`**: los escáneres
mezclan líneas de log (progreso, warnings de deprecación, banner) con la salida,
y eso rompería el parseo JSON.

### Comandos usados

| Escáner  | Comando                                                              |
|----------|--------------------------------------------------------------------|
| gitleaks | `gitleaks detect --log-opts=<historial> --redact --report-format json --report-path <tmp> --no-banner` |
| trivy    | `trivy fs --scanners vuln --format json --output <tmp> .`           |

(Coinciden con lo documentado en `docs/parsers.md`.) Los argumentos los arman
las funciones puras `gitleaksArgs(logOpts)` / `trivyArgs(reportPath)`, que
los tests comprueban literalmente.

### gitleaks: lo que git le entrega (`gitleaksGitEnv`)

gitleaks lee el diff que le da `git`, y la configuración del usuario puede
cambiar ese diff sin que nada falle: gitleaks entiende menos y devuelve `[]`.
Por eso los procesos de git de gitleaks corren con este entorno (se **añade** a
lo que ya hubiera en `GIT_CONFIG_COUNT`):

| Entorno | Evita |
|---|---|
| `core.safecrlf=false` | los avisos de CRLF en stderr, con los que gitleaks deja de leer |
| `color.ui=false` y `color.diff=false` | un diff con colores (`always` en tu configuración) que gitleaks no entiende y da por vacío |
| `log.showRoot=true` | con `false` en tu configuración, git no muestra el contenido del primer commit y sus claves pasan sin aviso |
| `log.showSignature=false` | con `true`, git escribe la verificación de firmas y gitleaks detiene el escaneo |
| `GIT_ATTR_SOURCE=<árbol vacío>` | que un `.gitattributes` con `-diff`, `binary` o `diff=<driver>` oculte el contenido de un archivo |
| `core.attributesFile=<dispositivo nulo>` (no en Windows) | lo mismo, desde un archivo de atributos global |

El id del árbol vacío depende del formato de objetos (SHA-1 o SHA-256), así que
se pide a git (`git hash-object -t tree --stdin` con entrada vacía) en cada
ejecución. Si git no lo da, la variable se omite y gitleaks falla como antes.
git detecta igualmente los binarios reales por su contenido.

Límites:

- `GIT_ATTR_SOURCE` existe desde **git 2.43**; con una versión anterior se
  ignora y un `.gitattributes` con `-diff` puede seguir ocultando archivos.
- `.git/info/attributes` no se puede anular: un `-diff` ahí sigue ocultando.
- En Windows no se anula el archivo de atributos global (no está comprobado que
  `NUL` sirva ahí).

### gitleaks: un `.gitleaks.toml` sin reglas

Un `.gitleaks.toml` con solo una lista de excepciones (`[allowlist]`) deja a
gitleaks **sin ninguna regla**: no busca nada y devuelve `[]`. Es un error muy
común de quien solo quería excluir algo. `GitleaksConfigProblem(dir)` lo
detecta con una lectura de texto tolerante (ignora comentarios, sin dependencia
de TOML): hace falta `[[rules]]` o `[extend]` con `useDefault = true` (o con
`path`/`url`). Si no, el arreglo es:

```toml
[extend]
useDefault = true
```

`pipelineguard check` lo muestra como "no se pudo revisar" (sale con `2`) y el
hook `pre-push` detiene el push con el mismo texto. **El comando raíz (la
Action) solo avisa en stderr**, para no cambiar el resultado de quien ya lo usa. Si
`GITLEAKS_CONFIG` o `GITLEAKS_CONFIG_TOML` están definidas no se comprueba nada,
y un archivo ilegible se deja a gitleaks.

### Los registros de los escáneres

Los registros de gitleaks y trivy traen códigos de color ANSI. Al construir los
errores se quitan (`stripANSI`), para que no aparezcan como `[90m7:08PM[0m`.

### gitleaks: `--redact`

Sin este flag, el reporte temporal contiene la clave completa (`Secret` y
`Match`) mientras dura el escaneo. PipelineGuard no usa ese valor, así que se
pide a gitleaks que lo reemplace por `REDACTED`. No afecta a los hallazgos ni a
`.gitleaksignore`, que se basa en commit, archivo, regla y línea.

### gitleaks: claves agregadas al resolver un merge (v1.3.0)

`git log -p` no muestra nada para un commit de merge, así que una clave escrita al
resolver un conflicto pasaba sin aviso. `--log-opts` repite las opciones que
gitleaks 8.30.1 usa por defecto (`--full-history --all --diff-filter=tuxdb`) y
agrega `--remerge-diff`, que muestra solo lo que el merge cambió por su cuenta.
El hook pre-push hace lo mismo con los commits del push.

- Necesita git 2.35 o posterior. Con uno anterior se escanea como antes, sin ver
  los merges.
- gitleaks no entiende la cabecera de un archivo en conflicto y deja el prefijo de
  git en la ruta. Por eso el prefijo es `./`, que `parsers.ParseGitleaks` quita. En
  `.gitleaksignore` esas huellas llevan `./`; las demás no cambian.

### trivy: solo vulnerabilidades (`--scanners vuln`)

Desde el Bloque 22, trivy corre con `--scanners vuln`. Sin ese flag, `trivy fs`
corre por defecto **también su escáner de secretos** (`default [vuln,secret]`):
duplicaba el trabajo de gitleaks y su resultado se descartaba igual, porque
`parsers.ParseTrivy` solo lee `Results[].Vulnerabilities`. Con el flag, el
escaneo es más rápido y el reporte no trae secretos que nadie usa.

Sintaxis **verificada** con `trivy fs --help` de trivy **v0.72.0** (la versión
que recomienda el README): `--scanners strings  comma-separated list of what
security issues to detect (allowed values: vuln,misconfig,secret,license)
(default [vuln,secret])`. No se ejecutó un escaneo real con el flag en la
máquina de desarrollo.

## Timeout

```go
var scanTimeout = 5 * time.Minute          // sobreescribible en tests
const scanWaitDelay = 5 * time.Second
```

Un escáner colgado ya no cuelga `pipelineguard` (ni el job de CI) sin límite.
Cuando vence `scanTimeout`, `exec.CommandContext` mata el proceso. Como `Run`
devuelve entonces un error genérico (`signal: killed` / exit status), el error
se **reemplaza** por uno explícito que envuelve `context.DeadlineExceeded`:

```
running gitleaks failed: timeout: gitleaks did not finish within 5m0s: context deadline exceeded (stderr: ...)
```

- Solo se trata como timeout si `Run` **falló** y el contexto venció. Un escaneo
  que terminó bien justo en el límite no se descarta.
- `scanTimeout` es una variable de paquete, con el mismo patrón que
  `gitleaksBinary`/`trivyBinary`, para que los tests usen algo como `10ms`.
- `cmd.WaitDelay = scanWaitDelay`: si el escáner lanzó procesos hijos que
  heredaron `stderr`, matar al padre no cierra el pipe, y `Wait` seguiría
  bloqueado hasta que terminen los hijos. `WaitDelay` limita esa espera, así que
  el timeout se cumple de verdad.

## La trampa de los códigos de salida: `isExecutionFailure`

```go
func isExecutionFailure(runErr error, reportFileHasContent bool) bool
```

Función **pura y testeable por separado**. Separa dos cosas que se confunden
fácil:

- **"El proceso no se pudo ejecutar en absoluto"** (o no terminó a tiempo) →
  error real. Binario no encontrado, sin permisos de ejecución, fallo al montar
  el comando, timeout (`scanTimeout`), error de E/S.
- **"El proceso corrió y salió con código ≠ 0"** → **NO es necesariamente un
  error.** Varias herramientas usan el código de salida para señalar "encontré
  hallazgos", no "me rompí".

`exit code != 0` **no** significa fallo de forma fiable:

| Herramienta | Sin hallazgos | Con hallazgos | Fallo real (args inválidos, binario roto) |
|-------------|---------------|---------------|-------------------------------------------|
| **gitleaks** | `0` | `1` (código de "leaks encontrados"; configurable con `--exit-code`) | `1` también → **ambiguo solo por el código** |
| **trivy** | `0` | `0` por defecto (necesita `--exit-code 1` para cambiarlo; no lo pasamos) | `> 0` |

> Los casos "sin hallazgos" y "con hallazgos" de gitleaks 8.30.1, y "con
> hallazgos" de trivy 0.72.0, están comprobados con los binarios reales. El resto
> viene de su documentación.

### Cuando gitleaks sale con `0` pero git falló

Comprobado con gitleaks 8.30.1: si el proceso de git del que lee falla (fuera de
un repositorio, o "dubious ownership" en un contenedor), gitleaks solo lo
**registra** en stderr, escribe `[]` y sale con `0`. Hasta v1.1.0 eso llegaba al
usuario como "✅ No se encontraron hallazgos".

`gitleaksGitFailure(stderr)` busca el error `stderr is not empty` que gitleaks
registra en ese caso y lo convierte en fallo real (exit `2`), con el mensaje de
git incluido. Como ese texto podría cambiar en otra versión, el orquestador hace
además una comprobación independiente con git (`Repo.IsShallow`, ver
`docs/orchestrator.md`), que también falla si git no puede leer el repositorio.

### Regla de decisión

`isExecutionFailure` devuelve `true` (fallo real) solo cuando:

1. `runErr` envuelve `context.DeadlineExceeded` → el escaneo superó
   `scanTimeout` y se mató. **Siempre fallo**, aunque haya un reporte parcial:
   no es confiable. Se evalúa **antes** del caso `*exec.ExitError`, porque el
   proceso muerto por el timeout también sale con código ≠ 0.
2. `runErr` es `*exec.Error` → el proceso **nunca arrancó** (binario ausente, no
   ejecutable, permisos). Siempre fallo.
3. `runErr` es `*exec.ExitError` (corrió, salió ≠ 0) **y** el archivo de reporte
   quedó vacío o no se generó (`reportFileHasContent == false`). Señal real de
   fallo.
4. `runErr` es cualquier otro error no nulo (setup del comando, E/S).

Devuelve `false` (éxito) cuando:

- `runErr == nil`, o
- el proceso salió con código ≠ 0 **pero** el archivo de reporte tiene contenido
  → se trata como "encontró hallazgos", se lee el reporte y se devuelve.

## Qué SÍ y qué NO cubren los tests automáticos

**Cubierto** (`internal/scanners/scanners_test.go`, sin binarios instalados):

- `isExecutionFailure` como función pura: `runErr=nil`; `*exec.Error` (binario no
  encontrado) → `true` con y sin contenido; `*exec.ExitError` con
  `reportFileHasContent=true` → `false`; con `false` → `true`; otro error
  arbitrario → `true`; error de timeout (envuelve `context.DeadlineExceeded`)
  → `true` con y sin contenido.
- `RunGitleaks()` / `RunTrivy()` cuando el binario **no está en PATH**: el nombre
  del binario es una variable de paquete (`gitleaksBinary`, `trivyBinary`) que el
  test sobreescribe con un nombre inexistente. Se verifica que el error menciona
  el nombre de la herramienta, `PATH` y la URL de instalación.
- **Timeout** (`TestRunGitleaks_Timeout`, `TestRunTrivy_Timeout`): `scanTimeout`
  se baja a `10ms` y el binario apunta al **propio ejecutable de test**
  (`os.Executable()`). Con la variable `PIPELINEGUARD_FAKE_SCANNER_SLEEP=30s`,
  `TestMain` hace que ese ejecutable solo duerma 30s en vez de correr tests.
  Se verifica que el error menciona `timeout` y el nombre de la herramienta,
  que cumple `errors.Is(err, context.DeadlineExceeded)`, y que la función
  vuelve mucho antes de los 30s. Es el patrón de "helper process" de Go: no
  depende de `sleep` ni de un shell, así que corre igual en el runner Linux de
  CI y en Windows.
- Git falla pero gitleaks sale con `0` y reporte `[]` → error
  (`TestRunGitleaks_GitFailureIsNotZeroFindings`).
- Argumentos exactos de cada escáner (`TestGitleaksArgs`,
  `TestTrivyArgs_VulnScannerOnly`, este último fija `--scanners vuln`).
- Chequeo en tiempo de compilación de que `RunGitleaks` y `RunTrivy` satisfacen
  `orchestrator.ScannerFunc`.

**Cubierto por los tests de integración**
(`cmd/pipelineguard/integration_test.go`, build tag `integration`, job propio en
CI): el flujo completo con gitleaks y trivy reales sobre repositorios
temporales. Casos: clave borrada con historial completo y con clon superficial,
clave vigente que cambió de línea, directorio que no es un repositorio y
dependencia vulnerable. También comprueban que el valor de la clave no aparece en
ninguna salida.

## Cómo correr los tests

```sh
go test ./internal/scanners/...

# Con gitleaks y trivy instalados (trivy descarga su base de vulnerabilidades):
go test -tags integration ./cmd/pipelineguard/
```

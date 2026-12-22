# Orquestación end-to-end (`internal/orchestrator`)

El paquete `internal/orchestrator` conecta todas las piezas de PipelineGuard en
un solo flujo: corre los escáneres habilitados, normaliza y combina sus
hallazgos, calcula el risk score, renderiza los reportes Markdown y SARIF, y
consulta a `internal/policy` si el build debe fallar.

Es el "pegamento" entre los paquetes de bloques anteriores. **No** ejecuta
binarios reales ni escribe archivos a disco. Ejecutar gitleaks/trivy es trabajo
de `internal/scanners` (Bloque 9, `docs/scanners.md`); escribir el SARIF a disco
e imprimir el Markdown es trabajo de `cmd/pipelineguard` (Bloque 10,
`docs/cmd.md`).

## Los escáneres se inyectan como funciones

```go
type ScannerFunc func() ([]byte, error)

func Run(cfg config.Config, runGitleaks, runTrivy ScannerFunc, repo Repo) (Result, error)

func RunWithBase(cfg config.Config, runGitleaks, runTrivy ScannerFunc, repo Repo, base string) (Result, error)
```

`Run` es `RunWithBase` con `base == ""`. `base` es la rama a la que apunta el
Pull Request; `cmd/pipelineguard` la lee de `GITHUB_BASE_REF` y la pasa como valor:
el orquestador **no lee el entorno**. Ver "Claves nuevas y antiguas" abajo.

`Run` no sabe *cómo* se obtiene la salida de gitleaks o trivy: recibe dos
`ScannerFunc` que, al invocarse, devuelven los bytes crudos del reporte JSON o
un error. En producción esos bytes se **leen del archivo de reporte** que cada
escáner escribe (`--report-path` / `--output` a un archivo temporal), no se
capturan de su stdout, que mezcla logs con el JSON (ver `docs/scanners.md`).

**Por qué:** así toda la lógica de conexión —qué escáner correr, cómo parsear,
cómo combinar, cuándo fallar— se puede testear con *closures* que devuelven
bytes fijos o errores simulados, **sin depender de que gitleaks/trivy estén
instalados**. Las implementaciones reales son `scanners.RunGitleaks` /
`scanners.RunTrivy` (`internal/scanners`, que envuelve `os/exec` con timeout).
`cmd/pipelineguard` solo las inyecta. En los tests son closures de una
línea.

## `Result`

```go
type Result struct {
    Findings   []parsers.Finding
    Score      int
    Counts     map[string]int
    Markdown   string
    SARIF      []byte
    ShouldFail bool
    Reason     string
    Warnings   []string
}
```

Todo lo que produce una corrida, en una sola estructura. El SARIF se devuelve
como `[]byte` (no se guarda a disco aquí).

`Warnings` (desde el Bloque 22) son avisos **no fatales** para el usuario: nunca
cambian `Findings`, `ShouldFail` ni el exit code. El orquestador **no** los
imprime (no conoce `os.Stderr`); `cmd/pipelineguard` los escribe a **stderr**
como `pipelineguard: warning: <texto>`, nunca a stdout, para no contaminar el
Markdown del comentario (ver `docs/cmd.md`). Hoy hay tres: el de semgrep (punto 3
del flujo), el de clon superficial y, desde v1.2.0, `se ignoraron N hallazgo(s)
por ignore_paths` (solo si N > 0). El de clon superficial va **también en el
Markdown**, porque indica que algo no se pudo revisar (ver "El repositorio git");
el de `ignore_paths` también, como `> ℹ️ Se ignoraron N hallazgo(s) por
ignore_paths.`

### Hallazgos aceptados (`RunWithAccepted`, v1.3.0)

`RunWithBase` es `RunWithAccepted(..., nil)`. `RunWithAccepted(cfg, runGitleaks,
runTrivy, repo, base, acc *accept.Set)` recibe el archivo de aceptados ya cargado:
el orquestador **no lee archivos** (`cmd/pipelineguard` lo carga del directorio de
trabajo). Cada hallazgo de gitleaks y de trivy cuya clave (`accept.KeyFor`) está
aceptada y vigente se descarta, uno por uno, después de `ignore_paths` y antes de
clasificar claves nuevas y antiguas, del risk score, de la política, del Markdown
y del SARIF. Se cuentan:

- `Result.Warnings` agrega `N hallazgo(s) aceptado(s) en
  .pipelineguard-accepted.yml.` y, si alguna aceptación venció y sus hallazgos
  volvieron, `N aceptación(es) de .pipelineguard-accepted.yml venció(ieron): sus
  hallazgos vuelven a aparecer.`
- El Markdown trae las mismas líneas (`report.Options.Accepted` y
  `AcceptedExpired`). Si solo quedaron hallazgos aceptados no dice "✅ No se
  encontraron hallazgos".

Un archivo inválido no llega aquí: `cmd/pipelineguard` falla con código `2` antes.
Sin archivo, nada cambia. Ver `docs/accept.md`.

## Flujo de `Run`

1. **gitleaks** — si `cfg.Scanners.Gitleaks` es `true`:
   - llama a `runGitleaks()`. Si devuelve error → `Run` devuelve
     `fmt.Errorf("running gitleaks scanner: %w", err)`.
   - si no, parsea con `parsers.ParseGitleaks`. Si el parseo falla → `Run`
     devuelve `fmt.Errorf("parsing gitleaks output: %w", err)`.
   - los `Finding` cuyo `File` coincide con `cfg.IgnorePaths` (`internal/ignore`)
     se descartan y se cuentan; el resto se acumula. Lo mismo vale para trivy.
     Si una regla es inválida, `Run` devuelve un error (`Load` ya la valida).
   - pregunta a `repo.IsShallow()`: un error aborta `Run` (git no puede leer el
     repositorio); `true` agrega el aviso de clon superficial.
   - ubica cada hallazgo en `HEAD` con `repo.CurrentLine` (ver "El repositorio git").
   - si `cfg.Scanners.Gitleaks` es `false`, **`runGitleaks` no se invoca nunca**.
2. **trivy** — mismo patrón exacto con `cfg.Scanners.Trivy`, `runTrivy` y
   `parsers.ParseTrivy` (mensajes `running trivy scanner` / `parsing trivy output`).
3. **semgrep** — no está implementado ni en el roadmap; el flag se acepta por
   compatibilidad. Con `cfg.Scanners.Semgrep` en
   `true` no se corre nada y el resultado es idéntico al de `false`, pero se
   agrega a `Result.Warnings` el aviso
   `scanners.semgrep está en true, pero semgrep no está implementado ni está en el roadmap: se ignora`.
   No es un error.
   Lo descartado por `ignore_paths` sale antes de la puntuación, la política, el
   Markdown y el SARIF. Con N > 0 se agrega el aviso a `Result.Warnings` y se
   pasa N a `report.GenerateMarkdownWith`. Con 0 no cambia nada.
4. `score := scoring.ComputeScore(findings, cfg.SeverityWeights)`
5. `counts := scoring.CountBySeverity(findings)`
6. `markdown := report.GenerateMarkdownWith(findings, score, counts, coverageNotices, report.Options{IgnoredByPath: n})`
7. `sarifBytes, err := report.GenerateSARIF(findings)` — si falla, `Run` devuelve
   `fmt.Errorf("generating SARIF report: %w", err)`.
8. `shouldFail, reason := policy.ShouldFail(findings, cfg)`
9. Devuelve el `Result` poblado y `error == nil`.

Cuando `Run` devuelve un error, el `Result` que lo acompaña es el valor cero
(`Result{}`).

## El repositorio git (`Repo`)

```go
type Repo interface {
    IsShallow() (bool, error)
    CurrentLine(file, commit string, line int) (current int, ok bool, err error)
    CommitsSince(base string) (map[string]bool, error)
}
```

La implementación real es `gitrepo.Repo` (`internal/gitrepo`), que ejecuta git.
Solo se consulta si gitleaks está activo: trivy no necesita git.

- **Clon superficial.** `actions/checkout` clona por defecto con un solo commit, y
  gitleaks no puede ver una clave que se borró antes. No es un error, para no
  romper a quien ya usa `@v1`: el exit code no cambia, pero el aviso sale en
  stderr y en el reporte, y este no muestra "✅".
- **Ubicación del hallazgo.** gitleaks informa la línea en el commit donde apareció
  la clave. `CurrentLine` usa `git blame` para saber dónde está esa línea en
  `HEAD`. Si se movió, se actualiza `Finding.Line`; si ya no está, se marca
  `Finding.LineGone`; si git no puede saberlo, el hallazgo queda como lo reportó
  gitleaks. `LineGone` **no** significa que el problema esté resuelto.

## Claves nuevas y antiguas (`RunWithBase`, v1.2.0)

Con `fetch-depth: 0`, gitleaks revisa todo el historial y todas las ramas. Se
escanea una sola vez y se clasifica por commit:

- Con `base != ""` y un clon completo, `repo.CommitsSince(base)` devuelve los
  commits que `HEAD` tiene y `origin/<base>` no (`git rev-list
  refs/remotes/origin/<base>..HEAD`; en GitHub, `HEAD` es el commit de merge del
  PR). Un hallazgo de gitleaks con commit que **no** está en ese conjunto queda
  `Preexisting`.
- Los de trivy, y los que no tienen commit, nunca son `Preexisting`.
- Si `CommitsSince` falla, no se clasifica nada (todo cuenta como nuevo) y se agrega
  un aviso de cobertura (en el Markdown y en `Warnings`; el error de git va solo a
  `Warnings`). En un clon superficial no se consulta nada y solo sale el aviso de
  clon superficial. Nunca es un error de `Run`.
- Con `fail_on: new` y sin `base`, `Warnings` lo dice.

`policy.ShouldFail` usa `Preexisting` solo si `fail_on` es `new`; el score, los
conteos y el SARIF incluyen todo.

## "Fallar ruidoso" ante errores de escaneo

Un error de un `ScannerFunc` significa que **el escaneo en sí falló**: el
binario no arrancó, salió con código ≠ 0 **sin** generar reporte, o superó el
timeout. (Un código ≠ 0 **con** reporte, como gitleaks con hallazgos, no es
error: ver `isExecutionFailure` en `docs/scanners.md`.) Lo mismo aplica si
después la salida no se puede parsear. Nada de eso se trata **nunca** como "no
se encontraron hallazgos":

- Si se tragara el error, un gitleaks roto en CI se vería como "0 secretos" —
  un falso negativo silencioso, justo lo que una herramienta de seguridad no
  debe hacer.
- Por eso `Run` aborta de inmediato y propaga el error envuelto con `%w` y con
  contexto de **qué escáner y qué paso** falló, para que el llamador
  (`cmd/pipelineguard`) pueda decidir salir con código de error y un mensaje
  claro.

## Cómo correr los tests

```sh
go test ./internal/orchestrator/...
```

`orchestrator_test.go` usa `ScannerFunc` de prueba (closures), nunca gitleaks o
trivy reales, y cubre:

- Ambos escáneres habilitados con JSON válido → `Result` combina los `Finding` de
  ambas fuentes.
- `cfg.Scanners.Gitleaks=false` → `runGitleaks` no se invoca (verificado con un
  flag capturado por la closure) y no hay hallazgos de gitleaks. Ídem para trivy.
- `runGitleaks` devuelve error simulado → `Run` devuelve error que menciona
  `gitleaks`, y `Result` es el valor cero. Ídem para trivy.
- `runGitleaks` devuelve bytes no-JSON → `Run` devuelve error (desde
  `ParseGitleaks`), sin panic.
- Ambos escáneres deshabilitados → `Result` con `Findings` vacío, `Score=0`, sin
  error (el SARIF sigue siendo un documento válido vacío).
- Clon superficial → aviso en `Warnings` y en el Markdown, sin error ni cambio en
  `ShouldFail`; repositorio ilegible → error; con gitleaks desactivado no se
  consulta git.
- Hallazgos de gitleaks ubicados en `HEAD`: línea movida, línea que ya no está y
  fallo de git.
- `cfg.Scanners.Semgrep=true` con el resto deshabilitado → sin error, sin
  hallazgos, `ShouldFail=false`, y exactamente un `Warnings` que menciona
  semgrep y "se ignora" (`TestRun_SemgrepFlagIgnored`).
- `cfg.Scanners.Semgrep=false` → `Warnings` vacío (`TestRun_SemgrepFalseNoWarnings`).
- `cfg.Enforce=true` con un hallazgo que supera el umbral → `Result.ShouldFail` y
  `Result.Reason` coinciden con lo que devuelve `policy.ShouldFail` directamente.
- `cfg.Enforce=true` con hallazgos por debajo del umbral → `ShouldFail=false`
  (`TestRun_EnforceBelowThresholdDoesNotFail`).

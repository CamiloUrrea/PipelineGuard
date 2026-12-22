# PipelineGuard — Documento de Arquitectura

## 1. Visión general

**PipelineGuard** es una herramienta de línea de comandos y una GitHub Action que orquesta escáneres de seguridad ya probados en la industria (gitleaks, trivy) y consolida sus resultados en **un único reporte normalizado, con severidad unificada y un risk score agregado**. Se agrega a cualquier repositorio con un step (`uses: CamiloUrrea/PipelineGuard/action@v1`) más los steps que instalan gitleaks y trivy, y corre automáticamente en cada Pull Request. En el equipo de cada persona, `pipelineguard check` hace la misma revisión antes de publicar y explica cómo arreglar cada problema (ver `docs/check.md`).

El valor del proyecto no está en la detección (eso ya lo hacen bien las herramientas subyacentes), sino en la **orquestación, normalización y experiencia de desarrollador**: un solo reporte legible en vez de un formato de salida distinto por herramienta que nadie revisa.

## 2. Alcance

### MVP (v1)
- Integración con **gitleaks** (secretos) y **trivy** (vulnerabilidades de dependencias). Trivy corre en modo **filesystem** (`trivy fs --scanners vuln .` sobre el directorio del repo), **no** contra imágenes de contenedor, y **solo** con su escáner de vulnerabilidades: su escáner de secretos (activo por defecto) duplicaría a gitleaks. PipelineGuard solo toma de su reporte las vulnerabilidades de dependencias (`Results[].Vulnerabilities`, a partir de manifiestos/lockfiles).
- Normalización de hallazgos a un esquema común.
- Cálculo de risk score agregado.
- Comentario de resumen en el PR + archivo SARIF.
- Modo informativo por defecto (no bloquea el build).
- Distribución como composite action + binario en GitHub Releases.

### Después del MVP
- **v1.2** (publicada) — `pipelineguard check`: revisión local antes de publicar (ver `docs/check.md`); separar las claves nuevas del PR de las antiguas, según su commit (hecho; trivy no se clasifica); aplicar `ignore_paths` (hecho).
- **v1.3** (publicada) — `pipelineguard check` avisa de claves privadas en variables públicas del navegador (`NEXT_PUBLIC_…`, `VITE_…`; ver `docs/check.md`); `pipelineguard init [--hook]` y un hook pre-push que revisa solo las claves nuevas de cada push (ver `docs/init.md`); `pipelineguard accept` y `.pipelineguard-accepted.yml`: aceptar un hallazgo concreto con motivo y fecha de vencimiento, en `check`, el comando raíz y el hook (ver `docs/accept.md`).
- **Planeado, sin versión** — firma de binarios con cosign (Sigstore) para trazabilidad de la cadena de suministro.
- **Fuera de alcance** — dashboards y servicios alojados: todo corre en el equipo o en el runner de cada persona.

## 3. Plataforma tecnológica

| Componente | Elección | Razón |
|---|---|---|
| Lenguaje | Go | Mismo lenguaje que gitleaks y trivy; binario único, rápido, sin runtime. |
| CLI framework | Cobra | Estándar de facto (usado por `gh`, `kubectl`). |
| Testing | `testing` + `testify/assert` | Librería estándar + aserciones legibles. |
| Release | GoReleaser | Compilación cruzada, checksums y changelog automatizados. |
| Distribución de la Action | Composite action (bash) + binario en GitHub Releases | Evita overhead de Docker; arranque casi instantáneo. Se publican binarios para Linux/macOS/Windows, y el binario se prueba en los tres sistemas; la Action solo está validada en Linux (`ubuntu-latest`, amd64). |
| Licencia | MIT | Máxima libertad de uso, alineado con el objetivo de que "cualquiera lo use". |

## 4. Arquitectura del sistema

```
Repo del usuario
   └─ .github/workflows/*.yml (una línea: uses: CamiloUrrea/PipelineGuard/action@v1)
        └─ composite action (action/action.yml, 7 steps; 5 hasta v1.0.x)
             ├─ 1. install.sh
             │     ├─ versión: input `version` o, si viene vacío, github.action_ref (v1.1.0; en v1.0.x, `v1`)
             │     ├─ vX.Y.Z tal cual; "v1" → la release real más alta (API de Releases); rama/SHA → error
             │     ├─ detecta OS/arch del runner
             │     ├─ descarga el binario correcto desde GitHub Releases
             │     └─ verifica el checksum (checksums.txt de GoReleaser)
             ├─ 2. run.sh → ejecuta el binario `pipelineguard`
             │     ├─ corre gitleaks y trivy como subprocesos, con timeout (internal/scanners)
             │     ├─ parsea sus salidas y normaliza severidad a Finding (internal/parsers)
             │     ├─ calcula risk score (internal/scoring)
             │     ├─ decide enforce/fail_threshold (internal/policy)
             │     ├─ genera Markdown + SARIF (internal/report)
             │     └─ sale con 0 / 1 / 2 (ver §9); run.sh guarda ese código como output
             ├─ 3. upload-sarif → pestaña Security de GitHub (opcional: continue-on-error)
             ├─ 4. comment.sh → publica/actualiza el comentario del PR con `gh api` (opcional: continue-on-error)
             ├─ 5. reporte → resumen del job ($GITHUB_STEP_SUMMARY)
             ├─ 6. ::warning si falló la subida del SARIF o el comentario
             └─ 7. gate.sh → lee el exit code y decide si el job falla (el único que decide)
```

El binario **no** habla con la API de GitHub. Solo escribe el SARIF a disco y
el Markdown a stdout. El comentario del PR lo publica `comment.sh` con
`gh api` (y `GH_TOKEN`), y la subida del SARIF la hace
`github/codeql-action/upload-sarif`.

## 5. Estructura del repositorio

Monorepo único, siguiendo el [Standard Go Project Layout](https://github.com/golang-standards/project-layout):

```
pipelineguard/
├── cmd/pipelineguard/       # comando raíz (la Action), check, init, accept y pre-push
├── internal/
│   ├── config/              # carga de .pipelineguard.yml + defaults
│   ├── parsers/             # parseo de gitleaks/trivy + normalización de severidad (Finding, SeverityRank)
│   │   └── testdata/        # fixtures JSON con la forma real de cada salida (valores ficticios)
│   ├── scoring/             # risk score ponderado + conteo por severidad
│   ├── policy/              # decisión de enforcement (ShouldFail)
│   ├── report/              # generación de Markdown (con truncado para el límite de GitHub) y SARIF
│   ├── orchestrator/        # une todo: escáneres → parsers → scoring → report → policy
│   ├── check/               # revisión local: áreas, explicación de cada problema y salida
│   ├── accept/              # hallazgos aceptados: IDs y .pipelineguard-accepted.yml
│   ├── ignore/              # reglas de ignore_paths (subconjunto de .gitignore)
│   ├── gitrepo/             # consultas a git: clon superficial, línea actual, commits de un push, hooks, submódulos
│   └── scanners/            # ejecución real de gitleaks/trivy (os/exec + timeout)
├── action/
│   ├── action.yml           # composite action (7 steps)
│   └── scripts/             # install.sh, run.sh, comment.sh, gate.sh + sus tests *_test.bats
├── docs/                    # documentación por componente (índice en docs/README.md)
├── .goreleaser.yaml
├── .github/
│   ├── workflows/
│   │   ├── ci.yml           # build/vet/gofmt/test (Linux, Windows y macOS) + integración + golangci-lint + govulncheck + shellcheck/bats, en cada PR y push a main
│   │   ├── self-scan.yml    # dogfooding: PipelineGuard sobre el propio repo (último binario publicado + ./action)
│   │   └── release.yml      # GoReleaser + tag flotante vN, en cada tag v*
│   ├── dependabot.yml       # gomod + github-actions (/ y /action), semanal
│   ├── ISSUE_TEMPLATE/      # issue forms (bug, feature) + config.yml
│   └── pull_request_template.md
├── .gitattributes           # LF en todo el repo (también en checkouts de Windows)
├── go.mod / go.sum
├── CONTRIBUTING.md / SECURITY.md
├── LICENSE (MIT)
└── README.md
```

La normalización de severidad vive en `internal/parsers` (cada parser mapea la
severidad nativa al enum unificado, y `SeverityRank` la ordena), no en
`internal/scoring`, que solo suma pesos y cuenta.

El repo de demostración (target vulnerable para pruebas de integración y capturas de portafolio) vive **separado**, como `pipelineguard-demo-vulnerable-app`, para no mezclar código inseguro-a-propósito con el código del producto.

## 6. Modelo de datos: normalización de hallazgos

Cada escáner reporta en su propio formato. Todo se normaliza a una estructura común antes de puntuar o reportar:

```go
type Finding struct {
    Tool     string // "gitleaks" | "trivy"
    Severity string // enum unificado: CRITICAL | HIGH | MEDIUM | LOW | INFO
    File     string
    Line     int
    Rule     string
    Message  string
    Commit   string // commit que introdujo el hallazgo (solo gitleaks)
    LineGone bool   // esa línea ya no está en el archivo en HEAD
}
```

Mapeo de severidad nativa → enum unificado:

| Herramienta | Severidad nativa | Severidad unificada |
|---|---|---|
| trivy | CRITICAL / HIGH / MEDIUM / LOW / UNKNOWN | mapeo directo (UNKNOWN → LOW) |
| gitleaks | (no tiene severidad nativa; solo detecta presencia) | todo secreto detectado → **CRITICAL**, siempre (constante en `internal/parsers/gitleaks.go`; **no** es configurable) |

## 7. Modelo de severidad y comportamiento por defecto

- **Por defecto, PipelineGuard es informativo**: los **hallazgos** nunca hacen fallar el build, solo se reportan. Un **fallo de la herramienta** (exit code `2`) sí hace fallar el job también en modo informativo: un escaneo roto nunca se hace pasar por "0 hallazgos".
- El equipo activa el enforcement explícitamente en `.pipelineguard.yml` (`enforce: true` + `fail_threshold`). La regla es: el build falla si **algún hallazgo** tiene severidad **igual o mayor** que `fail_threshold` (`policy.ShouldFail`). El umbral se compara **hallazgo por hallazgo**, no contra el risk score total. Desde v1.2.0, `fail_on: new` deja fuera las claves que ya estaban en el historial antes del PR (se distinguen por commit usando `GITHUB_BASE_REF`; ver `docs/config.md`).
- En el comentario del PR, la tabla de detalle se ordena por severidad (**CRITICAL primero**) y hay una tabla resumen de conteos. No hay otro énfasis visual especial para los CRITICAL (ver `docs/report.md`).
- Risk score = suma ponderada de hallazgos por severidad (pesos configurables, default: CRITICAL=10, HIGH=5, MEDIUM=2, LOW=1, INFO=0). Es informativo: **no** interviene en la decisión de enforcement.
- **Exit codes del binario**: `0` = OK (o modo informativo), `1` = violación real (enforce + algún hallazgo ≥ umbral), `2` = fallo de la herramienta (config inválida, escáner que falla o supera el timeout, error de E/S, uso incorrecto de la CLI). En la Action, `gate.sh` convierte ese código en el resultado del job (ver `docs/cmd.md` y `docs/action-gate.md`).

## 8. Configuración (`.pipelineguard.yml`)

```yaml
scanners:
  gitleaks: true
  trivy: true
  semgrep: false   # se acepta por compatibilidad, pero se ignora (con true, aviso en stderr)

enforce: false             # si es true, falla si ALGÚN hallazgo alcanza fail_threshold
fail_threshold: CRITICAL   # CRITICAL | HIGH | MEDIUM
fail_on: all               # all | new: con new, las claves anteriores al PR no cuentan para el umbral

severity_weights:
  CRITICAL: 10
  HIGH: 5
  MEDIUM: 2
  LOW: 1
  INFO: 0
```

> `ignore_paths` (lista de reglas tipo `.gitignore`) se **aplica desde v1.2.0**;
> hasta v1.1.1 se aceptaba y no hacía nada (ver `docs/config.md`).

## 9. Salidas

1. **Comentario en el PR** (Markdown): risk score total, tabla resumen de conteos por severidad y tabla de detalle ordenada por severidad, con como mucho 100 filas y ≤ 60.000 caracteres en total (GitHub rechaza comentarios de más de 65.536); si se omiten filas, un aviso remite a la pestaña Security / SARIF (ver `docs/report.md`). El binario lo genera a stdout; `run.sh` lo guarda en `pipelineguard-report.md` y `comment.sh` lo publica o actualiza vía `gh api` (un único comentario por PR).
2. **Archivo SARIF**: subido con `github/codeql-action/upload-sarif`, visible nativamente en la pestaña *Security* del repo. Nunca se trunca.
3. **Código de salida**: `0` = OK (o `enforce: false`); `1` = `enforce: true` y **algún hallazgo** con severidad ≥ `fail_threshold`; `2` = fallo de la herramienta. `gate.sh` lo traduce en el resultado del job.

## 10. Estrategia de testing

- **Unitarios (Go)**: todos los paquetes de `internal/` y `cmd/`, con `testing` + `testify`. Los parsers usan fixtures JSON con la forma real de las salidas de gitleaks/trivy, con valores ficticios. No ejecutan los escáneres reales: `internal/scanners` solo prueba "binario ausente", la regla de `isExecutionFailure` y el timeout (con el propio ejecutable de test como escáner falso).
- **Scripts de la Action (bash)**: `shellcheck` + `bats`, con `gh`/`curl`/`pipelineguard` falsos en PATH. Nunca red ni GitHub real.
- **Integración (Go)**: `cmd/pipelineguard/*integration_test.go` (build tag `integration`; en CI, en Linux, Windows y macOS) corre el flujo completo con gitleaks y trivy reales sobre repositorios temporales.
- **End-to-end de la Action**: **no hay un test automatizado**. La validación se hizo **a mano**, corriendo la Action real (release `v0.1.0`) contra un Pull Request real en `pipelineguard-demo-vulnerable-app`. Esa corrida encontró el bug `-f` vs `-F` de `comment.sh` (ver `docs/action-comment.md`). Con `v1.0.0` se repitió a mano en el mismo repo demo (runner `ubuntu-latest`, linux/amd64, `action@v1` sin input `version`): resolución de `v1` a `v1.0.0`, descarga con checksum verificado, gitleaks y trivy reales, subida de SARIF, comentario en el PR y fallo del gate con exit `1`. No se validó la Action en Windows ni macOS, ni con PRs desde forks, repos privados sin GitHub Advanced Security, ni repos con muchos hallazgos. Automatizar esa prueba sigue pendiente.
- **CI del propio proyecto**: `ci.yml` corre build + `go vet` + `gofmt` + tests, `golangci-lint`, `govulncheck`, y `shellcheck` + `bats`, en cada PR y push a `main`, con `GITHUB_TOKEN` de solo lectura (ver `docs/ci-cd.md`). Aparte, `self-scan.yml` hace *dogfooding*: corre la Action del propio PR (`uses: ./action`) con el último binario publicado (`version: v1`) sobre el repo, en modo informativo; no prueba el código Go del PR.

## 11. Release y versionado

- SemVer estricto (`v1.0.0`, `v1.2.3`).
- Tag flotante `v1` apuntando siempre al último release de la serie 1.x, para que los usuarios puedan fijar `uses: CamiloUrrea/PipelineGuard/action@v1`. Desde v1.1.0, el binario sigue a la versión de la Action: `@v1` instala el último `1.x` y `@v1.1.0` exactamente `v1.1.0` (`inputs.version || github.action_ref`, ver `docs/action.md`). En `v1.0.x`, `@v1.0.0` instala igualmente el último `1.x`.
- Flujo completo automatizado en `.github/workflows/release.yml`: GoReleaser (build matrix multiplataforma → checksums → changelog → publicación del GitHub Release) y, solo si GoReleaser tuvo éxito, el step **`Update floating major version tag`**, que deriva el major del tag (`v1.0.0` → `v1`) y hace `git tag -fa` + `git push --force` de ese tag mayor sobre el commit recién publicado (ver `docs/ci-cd.md`). El tag mayor lo mueve ese step, no GoReleaser.
- Pre-releases (`v1.1.0-rc.1`, cualquier tag que no sea `vX.Y.Z` limpio) **no** mueven el tag flotante, y `install.sh` tampoco las elige al resolver `v1`. Sí se pueden instalar pidiéndolas explícitamente (`version: v1.1.0-rc.1`, o fijando la Action a ese tag con v1.1.0); GoReleaser las publica como *pre-release* (`prerelease: auto`).
- Hoy `checksums.txt` **no** va firmado. La firma de binarios con cosign está planeada, sin versión asignada.

## 12. Roadmap resumido

| Versión | Contenido |
|---|---|
| v1.0 | gitleaks + trivy, modo informativo, comentario en PR + SARIF |
| v1.1 | publicada: el binario sigue a la versión de la Action; SARIF y comentario como integraciones opcionales; reporte en el resumen del job |
| v1.2 | `pipelineguard check` en local; claves nuevas y antiguas por separado (`fail_on`, por commit, solo en PRs); `ignore_paths` (aplicado) |
| v1.3 | `check`: claves privadas en variables públicas del navegador; `init` y hook pre-push (claves nuevas); `accept` (hallazgos aceptados con motivo y vencimiento); claves de merges o que ocultaba la configuración de git; pruebas en Windows y macOS |
| Sin versión | firma de binarios con cosign |
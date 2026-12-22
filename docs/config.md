# Configuración (`.pipelineguard.yml`)

El paquete `internal/config` carga el archivo **opcional** `.pipelineguard.yml`
del repositorio y lo convierte en un `Config` tipado. Solo entiende YAML: no hay
un cargador genérico multi-formato.

## API

### `DefaultConfig() Config`

Devuelve la configuración por defecto, que se usa cuando el archivo no existe y,
campo por campo, para cualquier valor que el archivo no especifique.

| Campo             | Valor por defecto                                   |
|-------------------|----------------------------------------------------|
| `Scanners.Gitleaks` | `true`                                           |
| `Scanners.Trivy`    | `true`                                           |
| `Scanners.Semgrep`  | `false`                                          |
| `Enforce`         | `false`                                            |
| `FailThreshold`   | `"CRITICAL"`                                        |
| `IgnorePaths`     | `nil`                                              |
| `SeverityWeights` | copia de `scoring.DefaultSeverityWeights` (`CRITICAL:10, HIGH:5, MEDIUM:2, LOW:1, INFO:0`) |

`SeverityWeights` es una **copia** del mapa de `internal/scoring`, no una
referencia: ni los llamadores ni el merge de YAML pueden mutar el mapa
compartido del paquete `scoring`.

### `Load(path string) (Config, error)`

1. **El archivo no existe** (`os.IsNotExist`): devuelve `DefaultConfig()` y
   `error == nil`. El archivo de configuración es opcional.
2. **El archivo existe**: parte de `cfg := DefaultConfig()` y aplica
   `yaml.Unmarshal(raw, &cfg)` encima. Los campos que el YAML no menciona
   conservan su valor por defecto (ver "Comportamiento de merge").
3. **Validación**: `FailThreshold` debe ser exactamente uno de `"CRITICAL"`,
   `"HIGH"` o `"MEDIUM"` (**case-sensitive**: `critical` es inválido). Si no,
   devuelve un error descriptivo que incluye el valor recibido.
4. **YAML malformado**: devuelve un `error` envuelto con `%w`. Nunca hace panic.

En cualquier caso de error, el `Config` devuelto es el valor cero (`Config{}`).

### `Warnings(path string) []string`

`Load` acepta claves que no conoce y las ignora, así que un error de escritura
como `fail_treshold` o `ignore_path` hacía creer que un ajuste estaba activo.
`Warnings` lee el archivo y lista, en español, cada clave desconocida con su
línea y, si se parece a una conocida (distancia de edición de 2 o menos), «¿Quisiste
decir `fail_threshold`?». También revisa las claves dentro de `scanners`
(`scanners.gitleks`). Las claves de `severity_weights` son libres. Nunca muestra
valores, y un archivo ausente o inválido no da avisos (eso lo informa `Load`).

El archivo se sigue aceptando: es un aviso en stderr, nunca un error. Lo imprimen
el comando raíz, `check`, `accept` y `pre-push`.

## Esquema de `.pipelineguard.yml`

```yaml
scanners:
  gitleaks: true
  trivy: true
  semgrep: false        # se acepta por compatibilidad, pero se ignora (con true, aviso en stderr)

enforce: false           # si es true, el build falla si ALGÚN hallazgo alcanza fail_threshold
fail_threshold: CRITICAL # CRITICAL | HIGH | MEDIUM
fail_on: all             # all | new: con new, las claves que ya estaban en el historial no cuentan para el umbral

severity_weights:
  CRITICAL: 10
  HIGH: 5
  MEDIUM: 2
  LOW: 1
  INFO: 0
```

| Clave YAML         | Tipo             | Descripción                                                                 |
|--------------------|------------------|----------------------------------------------------------------------------|
| `scanners.gitleaks`| `bool`           | Ejecutar gitleaks (detección de secretos).                                  |
| `scanners.trivy`   | `bool`           | Ejecutar trivy (vulnerabilidades de dependencias).                          |
| `scanners.semgrep` | `bool`           | Fuera del roadmap: se sigue **aceptando** en el YAML por compatibilidad, pero `internal/orchestrator` lo **ignora**: con `true` no corre semgrep ni da error, y el resultado es el mismo que con `false`. Desde el Bloque 22 sí se avisa: el binario imprime en **stderr** `pipelineguard: warning: scanners.semgrep está en true, pero semgrep no está implementado ni está en el roadmap: se ignora` (ver `docs/orchestrator.md`). |
| `enforce`          | `bool`           | Si es `true`, el build falla cuando **algún** hallazgo tiene severidad **igual o mayor** que `fail_threshold`. Implementado en `policy.ShouldFail` (ver `docs/policy.md`); `cmd/pipelineguard` lo traduce en el exit code `1` (ver `docs/cmd.md`). Con `false` (default) el modo es informativo y nunca falla. |
| `fail_threshold`   | `string`         | Umbral de **severidad** para el enforcement: `CRITICAL` \| `HIGH` \| `MEDIUM`. Se compara hallazgo por hallazgo; **no** tiene relación con el risk score total. |
| `fail_on`          | `string`         | Desde v1.2.0. `all` (default, el comportamiento de siempre) o `new`. Con `new`, en un Pull Request los hallazgos `Preexisting` (claves de gitleaks cuyo commit no es de este PR) no cuentan para `fail_threshold`. El score, los conteos, el reporte y el SARIF los siguen incluyendo. Cualquier otro valor es un error de configuración (exit `2`). Ver "`fail_on`" abajo. |
| `severity_weights` | `map[string]int` | Peso de cada severidad en el risk score. Sobreescribe los pesos por defecto llave por llave. |

### `ignore_paths`: se aplica desde v1.2.0

> **Aviso al actualizar:** hasta `v1.1.1`, `ignore_paths` se aceptaba en el YAML y
> **no hacía nada**. Desde `v1.2.0` se aplica. Si tu `.pipelineguard.yml` ya lo
> tenía escrito, al actualizar empezará a ocultar hallazgos. Revisa la lista.

`ignore_paths` (`[]string`) saca del resultado los hallazgos **de gitleaks y de
trivy** cuyo archivo coincide con alguna regla. Se descartan antes del risk score,
de los conteos, de la política (`enforce`), del Markdown y del SARIF. En
`pipelineguard check` se aplica a las claves (historial y cambios sin commit), a
los archivos sensibles, a las dependencias y a los avisos de dependencias sin
archivo de versiones fijas.

Nada se oculta en silencio: si se ignoró algo, el Markdown lo dice cerca del
inicio (`> ℹ️ Se ignoraron N hallazgo(s) por ignore_paths.`), el binario lo
avisa en stderr y `check` lo muestra en `Text` y en `--for-agent`. Si se ignoró
todo, el reporte no dice "No se encontraron hallazgos": dice que no quedaron
hallazgos fuera de `ignore_paths`. Con `check`, un área cuyos únicos hallazgos se
ignoraron no se lista como "REVISADO, SIN PROBLEMAS".

`ignore_paths` oculta rutas enteras y para siempre. Para hallazgos concretos, con
motivo y fecha de vencimiento, usa `pipelineguard accept` (desde v1.3.0; archivo
`.pipelineguard-accepted.yml`, ver `docs/accept.md`). El archivo se busca junto a
`.pipelineguard.yml`.

Es un subconjunto de `.gitignore`, implementado en `internal/ignore`:

| Regla | Significado |
|---|---|
| `*` y `?` | No cruzan `/`. También se admiten clases `[a-z]`. |
| `**` | Como segmento completo, cualquier cantidad de carpetas (`a/**/b`). Al final (`a/**`) exige al menos un nivel. |
| Sin `/` (salvo al final) | Coincide en cualquier profundidad: `*.pem`, `secret.txt`. |
| Con `/` | Se ancla a la raíz del repositorio: `docs/api`. Se acepta un `/` o `./` inicial. |
| Carpeta | Si la regla coincide con una carpeta, se ignora todo lo que tiene dentro: `testdata/`, `docs`, `a/b`. Con `/` al final solo coincide con carpetas, no con un archivo del mismo nombre. |
| Rutas | Siempre con `/`, relativas a la raíz (las `\` de la ruta se convierten a `/`; las de la regla no). Distingue mayúsculas. |

No se admite la negación (`!x`) ni los comentarios: una regla vacía, con `!`, con
un `[` sin cerrar, con segmentos vacíos (`a//b`) o con `..` es un **error de
configuración** (exit `2`) que nombra la regla. `Load` lo valida.

### `fail_on`: claves nuevas frente a claves antiguas (v1.2.0)

Con `fetch-depth: 0` gitleaks revisa todo el historial y todas las ramas, así que un
PR también muestra claves que ya estaban. El binario lee la rama base de la
variable de entorno `GITHUB_BASE_REF` (la define GitHub **solo** en eventos
`pull_request`) y marca como `Preexisting` cada hallazgo de gitleaks cuyo commit
no está en `git rev-list refs/remotes/origin/<base>..HEAD`.

- `fail_on: all` (default): sin cambios; todo cuenta.
- `fail_on: new`: lo `Preexisting` no cuenta para el umbral. Si con `enforce: true`
  se dejó fuera alguna que sí lo alcanzaba, el motivo (stderr) dice cuántas.
- Trivy no se clasifica: sus hallazgos no tienen commit, así que **siempre** cuentan.
- Sin `GITHUB_BASE_REF` (un `push`, o en local) no se clasifica nada y todo cuenta
  como nuevo; con `fail_on: new` el binario lo avisa en stderr.
- Si hay rama base pero no se pudo comparar (por ejemplo, falta `origin/<base>`),
  o el clon es superficial, tampoco se clasifica nada: todo cuenta como nuevo y el
  reporte lo avisa (en un clon superficial, solo con el aviso de clon superficial).
  Esto nunca hace fallar la herramienta.
- `pipelineguard check` no cambia: no usa `fail_on`.

## Comportamiento de merge con los defaults

`Load` arranca siempre desde `DefaultConfig()` y deja que `yaml.v3` decodifique
encima. Verificado empíricamente en `config_test.go`:

- **Campos de nivel superior**: un YAML con solo `enforce: true` deja todo lo
  demás igual a `DefaultConfig()`.
- **Bloque anidado `scanners`**: un YAML con solo `scanners: {gitleaks: false}`
  pone `Gitleaks = false` y **conserva** `Trivy = true` y `Semgrep = false`
  (yaml.v3 decodifica sobre el struct existente sin tocar los campos ausentes).
- **Mapa `severity_weights`**: un YAML con solo `severity_weights: {CRITICAL: 20}`
  cambia únicamente `CRITICAL` y **conserva** los pesos por defecto de `HIGH`,
  `MEDIUM`, `LOW` e `INFO` (yaml.v3 decodifica sobre el mapa existente sin
  vaciarlo).

Como este comportamiento de merge de yaml.v3 preserva los defaults tanto en el
struct anidado como en el mapa, **no hace falta merge manual campo por campo** en
`Load`. Los tests `TestLoad_NestedScannerMergePreservesDefaults` y
`TestLoad_SeverityWeightsMergePreservesDefaults` fijan esta garantía.

- **Slices (`ignore_paths`)**: yaml.v3 **reemplaza** el slice completo, no
  concatena. Como el default es `nil`, cualquier lista del YAML simplemente pasa
  a ser el valor. `Load` además valida cada regla (ver arriba).

## Cómo correr los tests

```sh
go test ./internal/config/...
```

Los tests (`config_test.go`) usan `testing` + `testify` y archivos de fixture en
un directorio temporal (`t.TempDir()`), nunca archivos reales en el repo.
Cubren: archivo ausente → defaults; YAML completo → todos los campos; YAML
parcial → defaults preservados; merge en `scanners` y en `severity_weights`;
que `scoring.DefaultSeverityWeights` no se muta por aliasing; `fail_threshold`
inválido y en minúsculas → error; y YAML malformado → error sin panic.

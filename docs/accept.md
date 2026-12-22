# Aceptar hallazgos (`pipelineguard accept`, desde v1.3.0)

Código: `internal/accept`, `cmd/pipelineguard/accept.go`.

Revisaste un hallazgo y decidiste vivir con él: una clave falsa de un tutorial,
una clave que ya revocaste, una vulnerabilidad que no te afecta. `accept` lo anota
en `.pipelineguard-accepted.yml`, con un motivo y una fecha, para que deje de
molestar. Cuando la fecha pasa, el hallazgo vuelve a aparecer.

```sh
pipelineguard check                       # cada problema muestra su ID: pg-1a2b3c4d
pipelineguard accept pg-1a2b3c4d --reason "Es un valor falso del tutorial"
pipelineguard accept pg-1a2b3c4d --reason "Clave ya revocada" --until 2027-01-31
```

| Opción | Significado |
|---|---|
| `--reason` | Obligatoria. Una sola línea, hasta 200 caracteres, sin caracteres de control. |
| `--until` | Último día de la aceptación, `AAAA-MM-DD`. Por defecto, dentro de 90 días. Debe ser futura y estar a un año o menos. |
| `--offline` | Como en `check`: trivy no usa internet. |
| `--config` | Como en `check`. El archivo de aceptados se busca junto al de configuración. |

`accept` repite la misma revisión que `check`, así que tarda lo mismo. Busca el
problema con ese ID y anota **todos** sus hallazgos de ahora. Al terminar dice qué
aceptó, hasta cuándo y que hay que subir el archivo a git. Si el problema es una
clave, avisa de que aceptar no la hace segura: si es real, revócala.

Sale con `0` si aceptó y con `2` si no pudo (ID desconocido, opciones inválidas,
archivo roto, fallo al escribir). Con un ID desconocido sugiere ejecutar
`pipelineguard check`. Si algún paso de la revisión falló pero el ID se encontró,
acepta igual y avisa de que la revisión quedó incompleta.

Si el ID ya está en el archivo y venció, `accept` actualiza el motivo y la fecha de
esa entrada en lugar de agregar otra. Un problema que hoy está aceptado y vigente
no aparece en la revisión, así que no se puede aceptar de nuevo hasta que venza.

## El archivo

`.pipelineguard-accepted.yml` en la raíz del repositorio, pensado para subirse a
git:

```yaml
# Hallazgos aceptados. Los crea `pipelineguard accept`.
accepted:
  - id: pg-1a2b3c4d
    title: "Token de GitHub en docs/example.md"
    reason: "Es un valor falso del tutorial"
    until: 2027-03-21
    keys:
      - "gitleaks:<huella>"
```

- `id`, `title`, `reason`, `until` y `keys` son obligatorios. No se admiten otros
  campos. `until` es `AAAA-MM-DD` y vale **hasta el final de ese día**, en la hora
  local.
- `keys` tiene una clave por hallazgo (ver abajo). No hay claves de valores
  secretos: nunca se guarda ni se calcula nada sobre el valor de una clave.
- Un archivo inválido (campo desconocido o faltante, motivo vacío, fecha mala,
  clave mal formada, `id` repetido, YAML roto) es un **error** que nombra la
  entrada, y termina con código `2` en `check`, `accept`, el comando raíz y el
  hook pre-push. Nunca se lee como "no hay nada aceptado". Un archivo que no existe
  sí significa que no hay nada aceptado.
- `accept` conserva las entradas y los comentarios que ya hay, y escribe de forma
  atómica (archivo temporal y renombrado). No sigue enlaces simbólicos: si el
  archivo es uno, `accept` se niega a escribir y los comandos que lo leen lo
  rechazan.
- Dónde se busca: junto al archivo de configuración. En `check`, `accept` y el hook
  es la raíz del repositorio (aunque ejecutes desde una subcarpeta). El comando
  raíz, el de la Action, usa el directorio de trabajo, igual que
  `.pipelineguard.yml`. Con `--config` en otra carpeta, el archivo va en esa carpeta.

## Qué se oculta exactamente

Cada hallazgo tiene una clave estable. **Un hallazgo se oculta solo si su propia
clave está aceptada y vigente.** El filtro actúa hallazgo por hallazgo, antes de
agrupar en problemas, de calcular el risk score y de aplicar `enforce` y
`fail_threshold`.

| Tipo | Clave |
|---|---|
| Clave (gitleaks) | `gitleaks:<huella>`: la huella de gitleaks (commit, archivo, regla y línea) |
| Dependencia (trivy) | `trivy:<archivo>:<paquete>@<versión instalada>:<CVE>` |
| Archivo sensible | `file:<ruta>` |
| Variable del navegador | `browser:<NOMBRE>:<archivo>`, una por archivo donde aparece |

Los avisos de "No se pudo revisar" no se pueden aceptar.

## Qué hace volver a un hallazgo

- **Que venza la fecha.** Se muestra otra vez como cualquier otro y una línea dice
  `N aceptación(es) de .pipelineguard-accepted.yml venció(ieron): sus hallazgos
  vuelven a aparecer.`
- **Una clave distinta**, aunque esté en el mismo archivo con la misma regla: otra
  huella, otra clave. Un problema con varias claves, si aceptaste una, sigue
  mostrando las demás.
- **Una vulnerabilidad nueva** del mismo paquete (otro CVE) o **otra versión** del
  paquete.
- **El mismo problema en otro archivo.**
- **Una clave que aún no está en un commit y luego se commitea.** La huella de
  gitleaks de un cambio sin commit no incluye el commit, así que al commitear
  cambia: hay que volver a aceptarla. Es lo correcto: es otro hallazgo, ahora en
  el historial. Mientras no se commitea, la huella solo dice archivo, regla y
  línea: si cambias la clave aceptada por otra en la misma línea, no lo verás hasta
  el commit. Por eso conviene aceptar lo que ya está en un commit.

## Qué se ve cuando algo se oculta

Un hallazgo aceptado siempre se cuenta, nunca desaparece sin decirlo:

- `check`: `ℹ N hallazgo(s) aceptado(s) en .pipelineguard-accepted.yml.`, en el
  texto y en `--for-agent`.
- Comando raíz: la misma línea en el Markdown (junto a la de `ignore_paths`) y en
  stderr. Si solo quedaron aceptados, el Markdown dice `No quedaron hallazgos fuera
  de lo aceptado…` y no `✅ No se encontraron hallazgos.`
- Hook pre-push: la línea en stderr.
- Un área cuyos únicos hallazgos se aceptaron no aparece como "REVISADO, SIN
  PROBLEMAS".

Cada problema de `check` muestra su ID (`ID: pg-1a2b3c4d`) bajo el título. El ID son
los primeros 8 dígitos hexadecimales del SHA-256 de sus claves ordenadas. Solo si dos
problemas distintos de una misma revisión coinciden, esos reciben más dígitos.

## Revísalo como código

**Quien pueda cambiar este archivo en un pull request puede ocultar hallazgos.**
Trátalo como código: pídele revisión (por ejemplo con `CODEOWNERS`), lee el motivo
y la fecha de cada entrada, y desconfía de los `until` lejanos. Por eso `check
--for-agent` le dice al agente que no ejecute `accept` ni edite el archivo sin
preguntar antes a la persona.

## Diferencia con `ignore_paths` y `.gitleaksignore`

| | `ignore_paths` | `.gitleaksignore` | `accept` |
|---|---|---|---|
| Qué oculta | Todo lo que hay en una ruta, hoy y mañana | Una huella de gitleaks | Hallazgos concretos, uno por uno |
| Vence | No | No | Sí, siempre |
| Motivo | No | No | Obligatorio |
| Se cuenta en el reporte | Sí | No | Sí |
| Alcanza trivy y archivos sensibles | Sí | No | Sí |

`.gitleaksignore` sigue funcionando: gitleaks lo lee solo, y esas claves no llegan a
PipelineGuard, así que no se cuentan. Para lo nuevo, prefiere `accept`.

## Cómo correr los tests

```sh
go test ./internal/accept/ ./internal/check/ ./cmd/pipelineguard/
go test -tags integration ./cmd/pipelineguard/   # con gitleaks y trivy reales
```

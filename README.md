# PipelineGuard

[![CI](https://github.com/CamiloUrrea/PipelineGuard/actions/workflows/ci.yml/badge.svg)](https://github.com/CamiloUrrea/PipelineGuard/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/CamiloUrrea/PipelineGuard)](https://github.com/CamiloUrrea/PipelineGuard/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**PipelineGuard** revisa tu proyecto antes de publicarlo: busca claves expuestas y dependencias vulnerables, y explica en español cómo arreglar cada problema. Sirve también para código escrito con IA.

Se puede usar de dos formas, juntas o por separado:

- **[En tu equipo](#revisar-en-tu-equipo-antes-de-publicar)**, con `pipelineguard check` y un hook opcional que revisa cada `git push`.
- **[En GitHub](#usar-como-github-action)**, como Action que comenta el resultado en cada Pull Request.

La detección la hacen [gitleaks](https://github.com/gitleaks/gitleaks) (claves) y [trivy](https://github.com/aquasecurity/trivy) (dependencias), que se instalan aparte. PipelineGuard reúne sus resultados en **un solo reporte** y dice también qué no pudo revisar. Es gratis y open source, no necesita cuenta y tu código no sale de tu equipo ni de tu runner. No garantiza que un proyecto sea seguro.

## Revisar en tu equipo antes de publicar

Disponible desde `v1.2.0`. Necesitas git, [gitleaks](https://github.com/gitleaks/gitleaks#installing) y [trivy](https://trivy.dev/docs/latest/getting-started/installation/) instalados.

1. Descarga el archivo para tu sistema desde [Releases](https://github.com/CamiloUrrea/PipelineGuard/releases/latest), descomprímelo y pon `pipelineguard` en una carpeta de tu `PATH`. También puedes clonar este repositorio y compilarlo con `go build ./cmd/pipelineguard`.
2. Ejecuta esto dentro de tu proyecto:

```sh
pipelineguard check
```

Busca claves en el historial, en los cambios sin commit y en los archivos nuevos; archivos `.env` subidos a git, y dependencias vulnerables. Para cada problema explica por qué importa y cómo arreglarlo, y también dice qué no se pudo revisar.

- Desde `v1.3.0` también avisa de claves privadas que un framework publica en el navegador por su prefijo, como `NEXT_PUBLIC_OPENAI_API_KEY`, aunque `.env` esté ignorado. Lo detecta por el nombre, sin leer el valor.
- `--for-agent` genera instrucciones para pegar en tu agente de código, sin el valor de ninguna clave.
- `--offline` evita que trivy descargue su base de vulnerabilidades. Tu código nunca sale de tu equipo.

Más detalles en [`docs/check.md`](docs/check.md). Si algo sobra, falta o no se entiende, [abre un issue](https://github.com/CamiloUrrea/PipelineGuard/issues). No pegues claves reales.

### Revisar cada `git push` (desde v1.3.0)

```sh
pipelineguard init          # crea .pipelineguard.yml con los valores por defecto
pipelineguard init --hook   # además, revisa cada git push
```

El hook mira **solo las claves nuevas** de lo que vas a publicar, sin trivy ni el historial completo, así que es rápido. Si encuentra una, detiene el push y te dice qué hacer; para saltarlo una vez: `git push --no-verify`. Se quita con `pipelineguard init --remove-hook`. Cada clon tiene su propio hook, y no sustituye a la revisión completa de `pipelineguard check`. Detalles en [`docs/init.md`](docs/init.md).

### Aceptar un hallazgo que ya revisaste (desde v1.3.0)

```sh
pipelineguard check                                             # cada problema muestra su ID
pipelineguard accept pg-1a2b3c4d --reason "Es un valor falso del tutorial"
```

Lo anota en `.pipelineguard-accepted.yml` con un motivo y una fecha (90 días por defecto, un año como máximo). Hasta entonces no aparece, pero siempre se cuenta; al vencer, vuelve. Solo oculta ese hallazgo: otra clave, otro CVE u otro archivo se siguen mostrando. Sube el archivo a git y revísalo como código: quien pueda cambiarlo puede ocultar hallazgos. Aceptar una clave real no la hace segura: revócala. Detalles en [`docs/accept.md`](docs/accept.md).

## Qué hace la Action

- Corre `gitleaks` y `trivy` sobre tu repositorio.
- Normaliza sus hallazgos a un esquema común con severidad unificada (`CRITICAL`/`HIGH`/`MEDIUM`/`LOW`/`INFO`).
- Publica un comentario en el Pull Request con la tabla de hallazgos y el risk score — y lo **actualiza** en cada push nuevo, sin duplicarlo. Si hay más de 100 hallazgos, el comentario muestra los 100 más graves y avisa cuántos omitió; el detalle completo queda en la pestaña Security.
- Sube un reporte [SARIF](https://docs.github.com/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning) a la pestaña **Security** de GitHub.
- Agrega el reporte al **resumen del job**, así que se ve aunque no se haya podido publicar el comentario (no existe en `v1.0.x`).
- Por defecto es **informativo**: los hallazgos no hacen fallar tu PR. Tú decides si y cuándo activar el bloqueo real. Ojo: un **fallo de la herramienta** (exit `2`: escáner ausente, timeout, configuración inválida) **sí** hace fallar el job también en modo informativo, para que un escaneo roto nunca pase por "0 hallazgos".
- El resultado del job lo decide **solo el gate** (el exit code de `pipelineguard`): si falla la subida del SARIF o la publicación del comentario (PRs desde forks, repos privados sin GitHub Advanced Security), la Action emite un aviso (`::warning`) y el job no se pone en rojo por eso. Con `v1.0.x` el comportamiento es el anterior: esos fallos sí hacen fallar el job (ver [Limitaciones conocidas](#limitaciones-conocidas)).

## Usar como GitHub Action

Agrega esto a un workflow de tu repositorio (ej. `.github/workflows/security.yml`):

```yaml
name: Security scan

on:
  pull_request:

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  pipelineguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0   # historial completo: sin esto no se ven las claves ya borradas

      # gitleaks y trivy no vienen preinstalados en los runners — instálalos antes:
      - uses: actions/setup-go@v7
        with:
          go-version: 'stable'
          cache: false
      - run: go install github.com/zricethezav/gitleaks/v8@v8.30.1
      - run: curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin v0.72.0

      - name: Run PipelineGuard
        uses: CamiloUrrea/PipelineGuard/action@v1
```

> **Nota sobre el instalador de trivy:** el script `install.sh` se descarga desde la rama `main` de trivy, no desde un release fijo (la versión `v0.72.0` sí queda fijada). Para máxima seguridad, descarga el binario del [release de trivy](https://github.com/aquasecurity/trivy/releases) y verifica su checksum.

> **`fetch-depth: 0` es importante.** Por defecto, `actions/checkout` descarga solo el último commit. Una clave que se subió y luego se borró sigue en el historial, pero gitleaks no puede verla. Si copiaste una versión anterior de este ejemplo, agrega esas dos líneas. Desde `v1.1.1`, PipelineGuard avisa en el reporte cuando el clon es superficial. Con el historial completo también aparecen claves antiguas y de otras ramas. Desde `v1.2.0`, en un Pull Request el reporte las separa: `### En este PR` (lo nuevo y las dependencias) y `### Claves que ya estaban en el historial`. Por defecto (`fail_on: all`) todas pueden bloquear el PR con `enforce: true`; con `fail_on: new` solo bloquean las nuevas. Las antiguas **no se arreglan solas**: siguen expuestas, así que, si alguna es real, **revócala primero**: borrarla del código no basta. La separación solo ocurre en eventos `pull_request` (donde GitHub define `GITHUB_BASE_REF`) y no se aplica a trivy.

Con eso, sin `.pipelineguard.yml`, corre con la configuración por defecto: ambos escáneres activos y modo informativo (los hallazgos no fallan el build).

### Qué versión del binario se instala

El binario **sigue a la versión de la Action**: con `@v1` se instala el último release `1.x`, y con un tag completo como `@v1.1.0`, exactamente ese tag. Si fijas la Action a una rama o a un SHA, indica la versión del binario con el input `version:` (p. ej. `version: v1` o `version: v1.1.0`); si no, la instalación falla con un mensaje que lo pide. Con `v1.0.x` el comportamiento es el anterior: la Action instala el último `1.x` aunque la fijes a `@v1.0.0` (ver [Limitaciones conocidas](#limitaciones-conocidas)).

## Configuración (opcional)

Crea un `.pipelineguard.yml` en la raíz de tu repo para ajustar el comportamiento:

```yaml
scanners:
  gitleaks: true
  trivy: true

enforce: true              # si es true, falla el build al superar fail_threshold
fail_threshold: CRITICAL   # CRITICAL | HIGH | MEDIUM
fail_on: new               # desde v1.2.0. all (default) | new: en un PR, las claves antiguas no hacen fallar el build (siguen en el reporte)

severity_weights:
  CRITICAL: 10
  HIGH: 5
  MEDIUM: 2
  LOW: 1
```

Ver [`docs/config.md`](docs/config.md) para el esquema completo.

## Cómo interpretar el resultado

| Código de salida | Significado |
|---|---|
| `0` | Sin hallazgos que igualen o superen `fail_threshold`, **o** modo informativo (`enforce: false`, el default) aunque haya hallazgos. |
| `1` | Hallazgo(s) que igualan o superan `fail_threshold`, con `enforce: true`. |
| `2` | Fallo de la herramienta en sí (escáner no encontrado, timeout, error de configuración, git no puede leer el repositorio) — no es un veredicto de seguridad. Hace fallar el job también en modo informativo. |

## Documentación

Este README cubre lo esencial para usarlo. Para el diseño interno, decisiones de arquitectura y el detalle de cada componente:

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — visión general y modelo de severidad.
- [`docs/README.md`](docs/README.md) — índice de todos los módulos, con explicación de cada uno.
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — cómo correr los tests y proponer cambios.
- [`SECURITY.md`](SECURITY.md) — cómo reportar una vulnerabilidad de forma privada.

## Estado del proyecto

- **Versión estable publicada: `v1.3.1`.** El tag flotante `v1` apunta a ella.
- **Validado** en ejecuciones reales de GitHub Actions (runner `ubuntu-24.04`):
  - Con `@v1`, `install.sh` resuelve `v1` a `v1.1.0`, descarga `pipelineguard_1.1.0_linux_amd64.tar.gz` y verifica su checksum.
  - Con la Action fijada a un tag completo (p. ej. `@v1.1.0-rc.1`) y sin input `version:`, se instala el binario de ese tag (`github.action_ref`).
  - `continue-on-error` funciona en los steps `uses:` de la composite action: con la subida del SARIF fallando (ruta inexistente), los steps siguientes se ejecutan, aparece el aviso y el reporte queda en el resumen del job. El resultado lo decide el gate.
  - Sin `pull-requests: write`, el comentario falla con `403`, aparece el aviso y el job solo falla por el gate.
  - El escaneo del propio repo (`self-scan.yml`) y Dependabot funcionan.
- **Validado en Windows y macOS** (CI, con gitleaks y trivy reales): `check`, `accept` y el hook. La Action solo se ha probado en Linux.
- **No validado:** la Action en Windows y macOS, Ubuntu 26, PRs desde forks, repos privados sin GitHub Advanced Security, y repos con muchos hallazgos (el truncado del comentario solo tiene pruebas unitarias).

### Limitaciones conocidas

- **Clones superficiales:** sin `fetch-depth: 0` se revisan los archivos actuales, pero no las claves borradas en commits anteriores. Desde `v1.1.1` el reporte lo avisa con "Revisión incompleta", sin cambiar el código de salida; hasta `v1.1.0` no se avisaba.
- **Errores de git (hasta `v1.1.0`):** si git no podía leer el repositorio (p. ej. "dubious ownership" en un job con contenedor), el reporte decía "0 hallazgos". Desde `v1.1.1` es un fallo de la herramienta (exit `2`).
- **PRs desde forks:** GitHub les da un `GITHUB_TOKEN` de solo lectura, así que la publicación del comentario y la subida del SARIF pueden fallar. Eso solo genera un aviso y el reporte queda en el resumen del job; el job no falla por eso (sí si falla el gate). No se ha probado con un fork real. Con `v1.0.x` el comportamiento es el anterior: el job falla.
- **Repos privados sin GitHub Advanced Security:** la subida del SARIF (`upload-sarif`) puede fallar, porque code scanning no está disponible. Mismo tratamiento que en los forks: aviso y el gate decide; con `v1.0.x`, job en rojo. Tampoco se ha probado en un repo así.
- **Claves nuevas y antiguas (desde `v1.2.0`):** se distinguen por commit, solo en eventos `pull_request` y para gitleaks; las dependencias de trivy no se clasifican. Si no se puede comparar con la rama base (o el clon es superficial), todo cuenta como nuevo y el reporte avisa. Hasta `v1.1.1` no se distinguían.
- **Qué no revisa:** archivos binarios (incluye texto en UTF-16), mensajes de commit y de etiquetas, ni el contenido de los submódulos.
- **Claves ocultas por la configuración de git (hasta `v1.2.0`):** con `color.ui=always`, o con archivos marcados `-diff` o `binary` en `.gitattributes`, una clave podía pasar sin aviso. Corregido en `v1.3.0`; lo de `.gitattributes` requiere git 2.43 o posterior.
- **Claves del primer commit (hasta `v1.3.0`):** con `log.showRoot=false` en tu configuración de git, pasaban sin aviso. Corregido en `v1.3.1`.
- **Claves agregadas al resolver un merge (hasta `v1.2.0`):** no se veían. Desde `v1.3.0` sí, con git 2.35 o posterior.
- `semgrep` no está implementado ni en el roadmap: `scanners.semgrep` se sigue aceptando por compatibilidad, pero se ignora (con `true`, el binario lo avisa en stderr).
- **`ignore_paths` (hasta `v1.1.1`):** se aceptaba en la configuración pero no hacía nada. Desde `v1.2.0` sí se aplica (ver [`docs/config.md`](docs/config.md)); un archivo que ya lo tenía puede empezar a ocultar hallazgos al actualizar, y el reporte dice cuántos ocultó. Es un subconjunto de `.gitignore` y no admite `!`.
- **Fijar la versión en `v1.0.x`:** `uses: CamiloUrrea/PipelineGuard/action@v1.0.0` fija los scripts de la Action, pero el binario se resuelve aparte con el input `version` (default `v1` en esas versiones), así que igual instala el último release `1.x`. Para fijar también el binario, agrega `with: { version: v1.0.0 }`. En `v1.1.0` el binario sigue a la versión de la Action (ver [Qué versión del binario se instala](#qué-versión-del-binario-se-instala)).
- **Windows y macOS:** los binarios no están firmados, así que el sistema puede mostrar una advertencia al abrirlos. La Action no se ha probado en esos runners.
- **Ubuntu 26:** sin probar; las ejecuciones reales cayeron en runners `ubuntu-24.04`.
- **Orden de los hallazgos:** entre hallazgos de igual severidad, el orden puede variar de una ejecución a otra.
- Los checksums de los binarios garantizan integridad, no autenticidad (la firma con cosign está planeada).

## Licencia

[MIT](LICENSE) — Camilo Urrea

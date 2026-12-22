# Documentación de PipelineGuard

PipelineGuard es una herramienta en Go que orquesta escáneres de seguridad
(gitleaks, trivy) y consolida sus hallazgos en un reporte unificado.

## Índice por bloques

- [Bloque 1] Modelo Finding + parser de gitleaks — ver docs/parsers.md
- [Bloque 2] Parser de trivy (vulnerabilidades de dependencias) — ver docs/parsers.md
- [Bloque 3] Cálculo de risk score — ver docs/scoring.md
- [Bloque 4] Generación de reporte Markdown — ver docs/report.md
- [Bloque 5] Generación de SARIF — ver docs/sarif.md
- [Bloque 6] Carga de configuración (.pipelineguard.yml) — ver docs/config.md
- [Bloque 7] Decisión de enforcement (ShouldFail) — ver docs/policy.md
- [Bloque 8] Orquestación end-to-end (internal/orchestrator) — ver docs/orchestrator.md
- [Bloque 9] Ejecución real de escáneres (internal/scanners) — ver docs/scanners.md
- [Bloque 10] Binario CLI (cmd/pipelineguard) — ver docs/cmd.md
- [Bloque 11] Configuración de release (.goreleaser.yaml) — ver docs/goreleaser.md
- [Bloque 12] Instalación verificada del binario (action/scripts/install.sh) — ver docs/action-install.md
- [Bloque 13] Ejecución del binario y composite action (action.yml) — ver docs/action-run.md y docs/action.md
- [Bloque 14] Subida de SARIF a GitHub Security — ver docs/action.md
- [Bloque 15] Publicación/actualización del comentario en el PR (action/scripts/comment.sh) — ver docs/action-comment.md
- [Bloque 16] Step final de enforcement (action/scripts/gate.sh) — ver docs/action-gate.md
- [Bloque 17] CI/CD del propio proyecto (.github/workflows/) — ver docs/ci-cd.md
- [Bloque 18] Fix de errcheck en main.go y sudo en instalación de bats (CI) — ver docs/cmd.md y docs/ci-cd.md
- [Bloque 19] Escape de pipes en reportes, limpieza de temporales, timeout de escáneres — ver docs/report.md, docs/action-comment.md, docs/scanners.md
- [Bloque 20] Fix de set +e en install_test.bats y tag flotante v1 en release.yml — ver docs/action-install.md, docs/ci-cd.md, docs/ARCHITECTURE.md
- [Bloque 21] Guardia de pre-release y resolve_version en install.sh — ver docs/action-install.md, docs/ci-cd.md
- [Bloque 22] Endurecimiento para v1.0.1 (Go 1.26, govulncheck, truncado del comentario, aviso de semgrep, trivy solo vuln, prerelease auto, README honesto) — ver docs/report.md, docs/scanners.md y docs/ci-cd.md
- [Bloque 23] Integraciones opcionales, binario que sigue a la Action, dogfooding e higiene del repo — ver docs/action.md, docs/action-install.md y docs/ci-cd.md
- [Bloque 24] Cierre de v1.1.0: documentación actualizada con los resultados de la validación real
- [Bloque 25] Cobertura honesta del historial (v1.1.1): aviso de clon superficial, fallo si git no puede leer el repo, `--redact`, commit de cada hallazgo y tests de integración con escáneres reales — ver docs/orchestrator.md, docs/scanners.md y docs/ci-cd.md
- [Bloque 26] `pipelineguard check`: revisión local antes de publicar — ver docs/check.md
- [Bloque 27] `ignore_paths` y claves nuevas frente a antiguas en un PR (`fail_on`) — ver docs/config.md
- [Bloque 28] Claves privadas en variables públicas del navegador (`pipelineguard check`, v1.3) — ver docs/check.md
- [Bloque 29] `pipelineguard init` y el hook pre-push que revisa las claves nuevas de cada push (v1.3) — ver docs/init.md
- [Bloque 30] `pipelineguard accept` y `.pipelineguard-accepted.yml`: aceptar hallazgos con motivo y fecha (v1.3) — ver docs/accept.md
- [Bloque 31] Búsqueda de bugs previa a la v1.3: claves ocultas por la configuración de git, avisos de submódulos y de configuración, CI en Windows y macOS — ver docs/scanners.md, docs/config.md y docs/ci-cd.md

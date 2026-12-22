# `pipelineguard init` y el hook pre-push (desde v1.3.0)

Código: `cmd/pipelineguard/init.go`, `cmd/pipelineguard/prepush.go` y `internal/gitrepo/{push,hooks}.go`.

## Uso

```sh
pipelineguard init                # crea .pipelineguard.yml
pipelineguard init --hook         # además, instala el hook pre-push
pipelineguard init --remove-hook  # quita el hook
```

Funciona desde cualquier carpeta de un repositorio de git y siempre actúa en la
raíz. Fuera de un repositorio falla con un mensaje claro. No hace preguntas.

## `init`

- Crea `.pipelineguard.yml` con los valores por defecto y comentarios cortos
  (`scanners`, `enforce`, `fail_threshold`, `fail_on`; `ignore_paths` va comentado).
  Equivale a la configuración por defecto: un test lo comprueba.
- Si el archivo ya existe **no lo toca**. Solo falla (código `2`) si `config.Load`
  lo rechaza. Se crea con `O_EXCL`: nunca reemplaza nada ni sigue un enlace simbólico.
- Sin `--hook`, avisa en una línea de que `pipelineguard init --hook` también
  revisa cada `git push`.
- Si `gitleaks` o `trivy` no están en el `PATH`, dice cuál falta (no es un error).

## `--hook`

Instala `pre-push` en la carpeta que da `git rev-parse --git-path hooks`, así que
respeta `core.hooksPath` (por ejemplo `.husky`) y los worktrees. Crea la carpeta
si falta y el archivo queda con modo `0755`. Nuestro hook se reconoce por una
línea de marca (`# pipelineguard-hook: …`).

| Situación | Resultado |
|---|---|
| No hay hook | Lo instala. |
| Hay uno nuestro | Lo actualiza. |
| Hay otro hook (o un enlace simbólico) | **No lo toca**, imprime la línea exacta para añadir a mano (`pipelineguard pre-push "$@" || exit $?`) y sale con `2`, porque no se hizo lo pedido. |
| `core.hooksPath` apunta fuera del repositorio (uno global) | No instala: afectaría a todos tus repositorios. Lo explica y sale con `2`. |

El hook es un script `sh`. Si `pipelineguard` no está en el `PATH`, avisa por
stderr de que ese push **no** se revisó y lo deja pasar; si está, ejecuta
`pipelineguard pre-push "$@"` con la entrada de git.

## `--remove-hook`

Borra el hook solo si tiene nuestra marca. Si no existe, lo dice y sale con `0`.
Si es de otra persona o herramienta, lo deja y sale con `2`. No se puede usar
junto con `--hook`.

## Qué hace el push

`pipelineguard pre-push <remoto> <url>` es un comando oculto que llama el hook.

1. Lee de stdin las líneas de git y salta los borrados de ramas. Si la entrada
   está mal formada, es un fallo de la herramienta.
2. Calcula los commits que **este push añade**: los alcanzables desde lo que subes
   y no desde `refs/remotes/<remoto>/*` ni desde lo que el remoto ya tiene
   (si el remoto se da como URL, solo cuenta lo que el remoto reporta y existe en
   tu copia). Si no hay ninguno, termina sin decir nada.
3. Ejecuta gitleaks una sola vez sobre esos commits. Nunca revisa el historial
   completo ni ejecuta trivy. En el comando de gitleaks solo van ids hexadecimales
   y opciones fijas, y los rangos se pasan como `<id> ^<id>` para no chocar con
   el límite de largo de argumentos.
4. Respeta `.pipelineguard.yml` de la raíz: `ignore_paths` (dice cuántos
   hallazgos ignoró) y `scanners.gitleaks: false` (avisa de que no se revisaron
   claves y deja pasar). `fail_threshold` no importa: una clave siempre detiene el
   push. `.gitleaksignore` sigue funcionando. También respeta
   `.pipelineguard-accepted.yml` de la raíz (ver `docs/accept.md`): lo aceptado no
   detiene el push pero se cuenta en stderr, y un archivo inválido sí lo detiene.

La salida va a stderr y es corta: nada si no hay nada que decir. Con claves, dice
cuántas son, dónde están, qué hacer (revocarla si ya se compartió; sacarla del
commit con `git commit --amend` o un rebase interactivo, porque borrarla en un
commit nuevo la deja en el historial; y `pipelineguard check` para la explicación
completa) y cómo saltarlo una vez. Nunca imprime el valor de una clave.

## Códigos de salida

| Código | Significado |
|---|---|
| `0` | Nada que decir, o se avisó de algo que no impide el push. |
| `1` | Hay claves nuevas: el push se detiene. |
| `2` | Falló la herramienta (configuración inválida, gitleaks ausente, git no pudo leer…). **El push también se detiene**: un fallo nunca se confunde con "no hay nada". Dice que no se revisó nada, por qué y cómo saltarlo. |

En `init`, `0` es "hecho" y `2` "no se pudo hacer lo pedido".

## Qué no cubre

- **Solo revisa claves.** Para dependencias vulnerables, archivos `.env` o claves
  en el navegador usa `pipelineguard check`.
- **Los hooks son por clon**: no se comparten con el equipo. Cada persona debe
  ejecutar `pipelineguard init --hook` en su copia.
- **`git push --no-verify` lo salta**, y también si `pipelineguard` no está en el
  `PATH` (en ese caso avisa).
- Solo mira los commits que el push añade. Lo que ya está en el remoto se revisa
  con `pipelineguard check` o con la Action.
- **No revisa archivos binarios**, y eso incluye texto guardado como UTF-16
  (PowerShell 5 lo hace con `>`), **ni mensajes de commit ni de etiquetas**: solo
  el contenido de los archivos.
- Un `.gitleaks.toml` sin reglas detiene el push (ver `docs/scanners.md`).
- Fuera de un repositorio, o dentro de `.git` o de uno bare, `init` lo dice con
  nuestras palabras; cualquier otro error de git conserva su detalle.

## Tests

`go test ./...` cubre lo puro y el manejo de archivos de `init`. Los tests con
git y gitleaks reales (`cmd/pipelineguard/hook_integration_test.go`, etiqueta
`integration`) compilan el binario, usan un repositorio bare local como remoto y
no leen tu configuración global de git.

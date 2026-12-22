package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"pipelineguard/internal/config"
	"pipelineguard/internal/gitrepo"
)

// hookMarker identifies a pre-push hook created by this command. A hook without
// it belongs to someone else and is never touched.
const hookMarker = "# pipelineguard-hook: lo gestiona `pipelineguard init --hook`"

// hookScript is the pre-push hook. If pipelineguard is not installed the push
// goes ahead, but says loudly that it was not reviewed.
const hookScript = `#!/bin/sh
` + hookMarker + `
# Revisa claves nuevas antes de cada push. Quítalo con: pipelineguard init --remove-hook
if ! command -v pipelineguard >/dev/null 2>&1; then
  echo "pipelineguard: AVISO: no está en PATH, así que este push NO se revisó." >&2
  exit 0
fi
exec pipelineguard pre-push "$@"
`

// configTemplate is the .pipelineguard.yml that init writes. It holds the
// defaults, so it must load as config.DefaultConfig() (covered by a test).
const configTemplate = `# Configuración de PipelineGuard. Todo es opcional: esto son los valores por defecto.
# Explicación de cada campo: docs/config.md

scanners:
  gitleaks: true   # busca claves en el código y en el historial de git
  trivy: true      # busca dependencias con vulnerabilidades conocidas
  semgrep: false   # todavía no se usa

# true hace fallar el build de la Action cuando hay hallazgos graves.
enforce: false

# Gravedad mínima que cuenta como grave: CRITICAL, HIGH o MEDIUM.
fail_threshold: CRITICAL

# all cuenta todas las claves; new deja fuera las que ya estaban antes del PR.
fail_on: all

# Archivos que no quieres revisar (reglas como .gitignore).
# ignore_paths:
#   - "testdata/"
#   - "*.example"
`

type initOptions struct {
	hook, removeHook bool
}

// initRepo is what init needs from git.
type initRepo interface {
	Root() (string, error)
	HooksDir() (dir string, inside bool, err error)
}

// runInit prepares the repository in the current directory. Exit codes: 0 done
// (or nothing to do), 2 it could not do what was asked.
func runInit(opts initOptions, repo initRepo, lookPath func(string) (string, error), stdout, stderr io.Writer) int {
	say := func(format string, a ...any) { _, _ = fmt.Fprintf(stdout, format+"\n", a...) }
	fail := func(format string, a ...any) int {
		_, _ = fmt.Fprintf(stderr, "pipelineguard: "+format+"\n", a...)
		return 2
	}

	if opts.hook && opts.removeHook {
		return fail("--hook y --remove-hook no se pueden usar juntos")
	}
	root, err := repo.Root()
	if err != nil {
		switch {
		case errors.Is(err, gitrepo.ErrNotRepository):
			return fail("%s. Ejecuta `git init` primero", err)
		case errors.Is(err, gitrepo.ErrNoWorkTree):
			return fail("%s", err)
		}
		// Anything else (dubious ownership, a broken repository) keeps git's
		// detail: the person needs it.
		return fail("git no pudo leer el repositorio de esta carpeta (si no hay uno, ejecuta `git init` primero): %s", oneLineErr(err))
	}

	if opts.removeHook {
		return removeHook(repo, say, fail)
	}

	code := 0
	cfgPath := filepath.Join(root, defaultConfigPath)
	created, err := createConfig(cfgPath)
	switch {
	case err != nil:
		return fail("no pude crear %s: %v", cfgPath, err)
	case created:
		say("✓ Creé %s con los valores por defecto.", defaultConfigPath)
	default:
		if _, err := config.Load(cfgPath); err != nil {
			// Keep going: the hook does not depend on the file being valid.
			code = fail("%s ya existe y no es válido (no lo toqué): %v", defaultConfigPath, err)
		} else {
			say("✓ %s ya existe: lo dejé como estaba.", defaultConfigPath)
		}
	}

	for _, tool := range []string{"gitleaks", "trivy"} {
		if _, err := lookPath(tool); err != nil {
			say("! %s no está instalado (o no está en PATH): sin él no se puede revisar esa parte.", tool)
		}
	}

	if opts.hook {
		code = max(code, installHook(repo, say, stderr))
	} else {
		say("Para revisar también cada `git push`, ejecuta: pipelineguard init --hook")
	}
	return code
}

// createConfig writes the template without replacing anything: O_EXCL makes the
// call fail if the path exists, a dangling symlink included, and never follows
// a symlink.
func createConfig(path string) (created bool, err error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if errors.Is(err, os.ErrExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if _, err := f.WriteString(configTemplate); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return false, err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return false, err
	}
	return true, nil
}

// hookState says who owns the pre-push hook at path.
type hookState int

const (
	hookAbsent hookState = iota
	hookOurs
	hookForeign
)

// inspectHook never follows a symlink: a link is someone else's file.
func inspectHook(path string) (hookState, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return hookAbsent, nil
	}
	if err != nil {
		return hookForeign, err
	}
	if !info.Mode().IsRegular() {
		return hookForeign, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return hookForeign, err
	}
	defer func() { _ = f.Close() }()
	head := make([]byte, 64<<10)
	n, err := io.ReadFull(f, head)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return hookForeign, err
	}
	for line := range bytes.SplitSeq(head[:n], []byte("\n")) {
		if string(bytes.TrimRight(line, "\r")) == hookMarker {
			return hookOurs, nil
		}
	}
	return hookForeign, nil
}

// hookTarget finds the hook file, or explains why it must not be touched.
func hookTarget(repo initRepo) (path string, problem string, err error) {
	dir, inside, err := repo.HooksDir()
	if err != nil {
		return "", "", err
	}
	if !inside {
		return "", fmt.Sprintf("la carpeta de hooks de git (%s) está fuera de este repositorio, "+
			"probablemente por un core.hooksPath global. Instalar ahí afectaría a todos tus repositorios, así que no lo hice. "+
			"Si lo quieres, configura core.hooksPath solo para este repositorio o añade tú mismo la llamada `pipelineguard pre-push \"$@\"` a ese hook.", dir), nil
	}
	return filepath.Join(dir, "pre-push"), "", nil
}

func installHook(repo initRepo, say func(string, ...any), stderr io.Writer) int {
	errf := func(format string, a ...any) int {
		_, _ = fmt.Fprintf(stderr, "pipelineguard: "+format+"\n", a...)
		return 2
	}
	path, problem, err := hookTarget(repo)
	switch {
	case err != nil:
		return errf("%v", err)
	case problem != "":
		return errf("no instalé el hook: %s", problem)
	}

	state, err := inspectHook(path)
	if err != nil {
		return errf("no pude leer %s: %v", path, err)
	}
	switch state {
	case hookForeign:
		return errf("ya existe un hook pre-push que no es de PipelineGuard (%s) y no lo toqué.\n"+
			"Para usarlo con PipelineGuard, añade esta línea a ese hook, antes de cualquier otra que lea la entrada:\n\n"+
			"  pipelineguard pre-push \"$@\" || exit $?\n", path)
	case hookOurs:
		if err := replaceHook(path); err != nil {
			return errf("no pude actualizar %s: %v", path, err)
		}
		say("✓ Actualicé el hook pre-push (%s).", path)
	default:
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return errf("no pude crear la carpeta de hooks: %v", err)
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
		if err != nil {
			return errf("no pude crear %s: %v", path, err)
		}
		_, werr := f.WriteString(hookScript)
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			_ = os.Remove(path)
			return errf("no pude escribir %s: %v", path, werr)
		}
		if err := os.Chmod(path, 0o755); err != nil {
			return errf("no pude dar permiso de ejecución a %s: %v", path, err)
		}
		say("✓ Instalé el hook pre-push (%s).", path)
	}
	say("Cada `git push` revisará solo claves nuevas. Para saltarlo una vez: git push --no-verify. Para quitarlo: pipelineguard init --remove-hook")
	return 0
}

// replaceHook swaps our own hook for the current version without ever leaving
// a half-written file.
func replaceHook(path string) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".pre-push-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.WriteString(hookScript); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o755); err != nil {
		return err
	}
	// The hook may have changed hands since it was inspected.
	if state, err := inspectHook(path); err != nil || state != hookOurs {
		return errors.New("el hook cambió mientras lo actualizaba")
	}
	return os.Rename(tmp.Name(), path)
}

func removeHook(repo initRepo, say func(string, ...any), fail func(string, ...any) int) int {
	path, problem, err := hookTarget(repo)
	switch {
	case err != nil:
		return fail("%v", err)
	case problem != "":
		return fail("no toqué ningún hook: %s", problem)
	}
	state, err := inspectHook(path)
	if err != nil {
		return fail("no pude leer %s: %v", path, err)
	}
	switch state {
	case hookAbsent:
		say("No hay hook pre-push en este repositorio: no hay nada que quitar.")
		return 0
	case hookForeign:
		return fail("el hook pre-push (%s) no es de PipelineGuard y no lo borré. Si llama a `pipelineguard pre-push`, quita esa línea a mano.", path)
	}
	if err := os.Remove(path); err != nil {
		return fail("no pude borrar %s: %v", path, err)
	}
	say("✓ Quité el hook pre-push (%s).", path)
	return 0
}

func oneLineErr(err error) string {
	return strings.Join(strings.Fields(err.Error()), " ")
}

func newInitCmd() *cobra.Command {
	var opts initOptions

	cmd := &cobra.Command{
		Use:   "init",
		Short: "Prepara este repositorio: crea .pipelineguard.yml y, si quieres, revisa cada git push",
		Long: "Crea .pipelineguard.yml con los valores por defecto si no existe (nunca reemplaza el tuyo).\n" +
			"Con --hook instala un hook pre-push que revisa solo las claves nuevas de cada push.\n" +
			"Con --remove-hook lo quita. Nunca toca un hook que no creó PipelineGuard.\n\n" +
			"Sale con 0 si hizo lo pedido y 2 si no pudo.",
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(*cobra.Command, []string) error {
			os.Exit(runInit(opts, new(gitrepo.Repo), exec.LookPath, os.Stdout, os.Stderr))
			return nil
		},
	}
	cmd.Flags().BoolVar(&opts.hook, "hook", false, "instala un hook pre-push que revisa las claves nuevas de cada push")
	cmd.Flags().BoolVar(&opts.removeHook, "remove-hook", false, "quita el hook pre-push creado por --hook")
	return cmd
}

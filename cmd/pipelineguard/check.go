package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"pipelineguard/internal/accept"
	"pipelineguard/internal/check"
	"pipelineguard/internal/config"
	"pipelineguard/internal/gitrepo"
	"pipelineguard/internal/scanners"
)

// checkOptions are the flags of `pipelineguard check`.
type checkOptions struct {
	configPath string
	forAgent   bool
	offline    bool
}

// checkExitCode maps a check result onto the exit codes of the binary. Unlike
// the root command it does not depend on `enforce`: that setting decides whether
// CI fails, while here 1 is what lets a hook or an agent react.
func checkExitCode(r check.Result) int {
	switch {
	case r.Failed():
		return 2
	case len(r.Blocking) > 0:
		return 1
	default:
		return 0
	}
}

// project is what `check` and `accept` both work on: the configuration, the
// repository and the accepted findings of the project in the current folder.
type project struct {
	cfg  config.Config
	repo *gitrepo.Repo
	// accepted is the loaded .pipelineguard-accepted.yml and acceptedPath where
	// it lives: next to the configuration file, so at the repository root unless
	// --config points somewhere else.
	accepted     *accept.Set
	acceptedPath string
}

// openProject moves to the repository root, loads the configuration and the
// accepted findings. On failure it says why on stderr and returns false: a
// broken file is never read as "nothing accepted".
func openProject(configPath string, now time.Time, stderr io.Writer) (*project, bool) {
	fail := func(format string, a ...any) (*project, bool) {
		_, _ = fmt.Fprintf(stderr, "pipelineguard: "+format+"\n", a...)
		return nil, false
	}
	cfgPath, err := filepath.Abs(configPath)
	if err != nil {
		return fail("%v", err)
	}

	// Review the whole project even from a subfolder. Outside a repository, stay
	// here: check.Run reports what could not be reviewed.
	repo := new(gitrepo.Repo)
	if root, err := repo.Root(); err == nil {
		if err := os.Chdir(root); err != nil {
			return fail("%v", err)
		}
		if configPath == defaultConfigPath {
			cfgPath = filepath.Join(root, defaultConfigPath)
		}
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		return fail("loading config %q: %v", cfgPath, err)
	}
	warnUnknownKeys(cfgPath, stderr)
	acceptedPath := filepath.Join(filepath.Dir(cfgPath), accept.FileName)
	acc, err := accept.Load(acceptedPath, now)
	if err != nil {
		return fail("%v", err)
	}
	return &project{cfg: cfg, repo: repo, accepted: acc, acceptedPath: acceptedPath}, true
}

// review runs every area of `check`. It is the same review for `check` and
// `accept`, so the IDs one prints are the ones the other takes.
func (p *project) review(offline bool, stderr io.Writer) check.Result {
	if offline {
		_, _ = fmt.Fprintln(stderr, "pipelineguard: revisando sin conexión…")
	} else {
		_, _ = fmt.Fprintln(stderr, "pipelineguard: revisando… Tu código no sale de este equipo. trivy puede descargar su base de vulnerabilidades (evítalo con --offline).")
	}

	return check.RunWithAccepted(p.cfg, p.repo, check.Scanners{
		GitleaksHistory:  scanners.RunGitleaks,
		GitleaksStaged:   scanners.RunGitleaksStaged,
		GitleaksWorktree: scanners.RunGitleaksWorktree,
		GitleaksConfig:   func() error { return scanners.GitleaksConfigProblem(".") },
		Trivy:            func() ([]byte, error) { return scanners.RunTrivyLocal(offline) },
		ReadFile:         check.ReadProjectFile,
	}, p.accepted)
}

// runCheck reviews the project in the current directory. The report goes to
// stdout; progress and errors go to stderr.
func runCheck(opts checkOptions, stdout, stderr io.Writer) int {
	proj, ok := openProject(opts.configPath, time.Now(), stderr)
	if !ok {
		return 2
	}
	result := proj.review(opts.offline, stderr)

	render := check.Text
	if opts.forAgent {
		render = check.ForAgent
	}
	if _, err := io.WriteString(stdout, render(result)); err != nil {
		_, _ = fmt.Fprintf(stderr, "pipelineguard: writing report to stdout: %v\n", err)
		return 2
	}
	return checkExitCode(result)
}

func newCheckCmd() *cobra.Command {
	var opts checkOptions

	cmd := &cobra.Command{
		Use:   "check",
		Short: "Revisa el proyecto en tu equipo antes de publicarlo",
		Long: "Busca claves en el historial, en los cambios sin commit y en los archivos nuevos,\n" +
			"archivos .env expuestos, claves privadas en variables públicas del navegador y\n" +
			"dependencias vulnerables. Explica cómo arreglar cada\n" +
			"problema y qué no se pudo revisar.\n\n" +
			"Lo que ya aceptaste con `pipelineguard accept` no aparece, pero se cuenta.\n\n" +
			"Sale con 0 si nada bloquea, 1 si algo alcanza fail_threshold y 2 si algún paso falló.",
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(*cobra.Command, []string) error {
			os.Exit(runCheck(opts, os.Stdout, os.Stderr))
			return nil
		},
	}

	cmd.Flags().StringVar(&opts.configPath, "config", defaultConfigPath,
		"ruta al archivo de configuración .pipelineguard.yml")
	cmd.Flags().BoolVar(&opts.forAgent, "for-agent", false,
		"genera instrucciones para pegar en un agente de código, sin valores de claves")
	cmd.Flags().BoolVar(&opts.offline, "offline", false,
		"no usa internet: trivy usa la base de vulnerabilidades que ya tenga")
	return cmd
}

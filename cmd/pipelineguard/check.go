package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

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

// runCheck reviews the project in the current directory. The report goes to
// stdout; progress and errors go to stderr.
func runCheck(opts checkOptions, stdout, stderr io.Writer) int {
	cfgPath, err := filepath.Abs(opts.configPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "pipelineguard: %v\n", err)
		return 2
	}

	// Review the whole project even from a subfolder. Outside a repository, stay
	// here: check.Run reports what could not be reviewed.
	repo := new(gitrepo.Repo)
	if root, err := repo.Root(); err == nil {
		if err := os.Chdir(root); err != nil {
			_, _ = fmt.Fprintf(stderr, "pipelineguard: %v\n", err)
			return 2
		}
		if opts.configPath == defaultConfigPath {
			cfgPath = filepath.Join(root, defaultConfigPath)
		}
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "pipelineguard: loading config %q: %v\n", cfgPath, err)
		return 2
	}

	if opts.offline {
		_, _ = fmt.Fprintln(stderr, "pipelineguard: revisando sin conexión…")
	} else {
		_, _ = fmt.Fprintln(stderr, "pipelineguard: revisando… Tu código no sale de este equipo. trivy puede descargar su base de vulnerabilidades (evítalo con --offline).")
	}

	result := check.Run(cfg, repo, check.Scanners{
		GitleaksHistory:  scanners.RunGitleaks,
		GitleaksStaged:   scanners.RunGitleaksStaged,
		GitleaksWorktree: scanners.RunGitleaksWorktree,
		Trivy:            func() ([]byte, error) { return scanners.RunTrivyLocal(opts.offline) },
		ReadFile:         check.ReadProjectFile,
	})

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

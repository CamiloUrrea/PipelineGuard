// Command pipelineguard runs the full PipelineGuard flow as a single CLI
// command: load config, run the enabled scanners via the orchestrator, write
// the SARIF report to disk, and print the Markdown report to stdout.
//
// The real logic lives in runApp/exitCode (both dependency-injected and pure),
// so main() and Cobra's RunE are just wiring — see docs/cmd.md.
package main

import (
	"fmt"
	"io"
	"os"
	"time"

	"github.com/spf13/cobra"

	"pipelineguard/internal/accept"
	"pipelineguard/internal/config"
	"pipelineguard/internal/gitrepo"
	"pipelineguard/internal/orchestrator"
	"pipelineguard/internal/scanners"
)

// version is injected at build time by GoReleaser
// (-X main.version=... in .goreleaser.yaml); "dev" for local builds.
var version = "dev"

// defaultConfigPath is where the configuration is looked for by default.
const defaultConfigPath = ".pipelineguard.yml"

// Exit codes are the binary's contract with CI:
//
//	0 → success, nothing exceeded the configured threshold.
//	1 → success, but policy.ShouldFail said the build must fail (a real security
//	    violation, not a tool error).
//	2 → the tool itself failed (bad config, scanner error, SARIF write error).
//
// exitCode is pure so it can be tested directly.
func exitCode(err error, shouldFail bool) int {
	switch {
	case err != nil:
		return 2
	case shouldFail:
		return 1
	default:
		return 0
	}
}

// runApp executes the whole flow with its dependencies injected, so it can be
// tested without a real config file or real scanners.
//
// Error messages and orchestrator warnings go to stderr; only the Markdown
// report goes to stdout, because that stdout is posted as the PR comment.
func runApp(
	cfgPath, sarifOutPath string,
	loadConfig func(string) (config.Config, error),
	runOrchestrator func(config.Config) (orchestrator.Result, error),
	writeFile func(string, []byte) error,
	stdout, stderr io.Writer,
) int {
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		// Write errors on stderr are ignored on purpose here and below: if
		// stderr is unwritable there is nothing useful left to do, and the
		// exit code already reports the failure.
		_, _ = fmt.Fprintf(stderr, "pipelineguard: loading config %q: %v\n", cfgPath, err)
		return exitCode(err, false)
	}

	result, err := runOrchestrator(cfg)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "pipelineguard: %v\n", err)
		return exitCode(err, false)
	}

	// Warnings never go to stdout: that would end up in the PR comment.
	for _, w := range result.Warnings {
		_, _ = fmt.Fprintf(stderr, "pipelineguard: warning: %s\n", w)
	}

	if err := writeFile(sarifOutPath, result.SARIF); err != nil {
		_, _ = fmt.Fprintf(stderr, "pipelineguard: writing SARIF report to %q: %v\n", sarifOutPath, err)
		return exitCode(err, false)
	}

	if _, err := fmt.Fprintln(stdout, result.Markdown); err != nil {
		_, _ = fmt.Fprintf(stderr, "pipelineguard: writing report to stdout: %v\n", err)
		return exitCode(err, false)
	}

	if result.ShouldFail {
		_, _ = fmt.Fprintf(stderr, "pipelineguard: %s\n", result.Reason)
	}

	return exitCode(nil, result.ShouldFail)
}

// warnUnknownKeys tells on stderr which keys of the configuration file are
// ignored. The file is still accepted: it is only a warning.
func warnUnknownKeys(path string, stderr io.Writer) {
	for _, w := range config.Warnings(path) {
		_, _ = fmt.Fprintf(stderr, "pipelineguard: aviso: %s\n", w)
	}
}

// warnGitleaksConfig tells on stderr that gitleaks has no rules. The root command
// only warns, so that upgrading never changes the result of an existing pipeline.
func warnGitleaksConfig(dir string, stderr io.Writer) {
	if err := scanners.GitleaksConfigProblem(dir); err != nil {
		_, _ = fmt.Fprintf(stderr, "pipelineguard: aviso: %s\n", err)
	}
}

// loadConfigWarning is config.Load that also warns about unknown keys.
func loadConfigWarning(stderr io.Writer) func(string) (config.Config, error) {
	return func(path string) (config.Config, error) {
		cfg, err := config.Load(path)
		if err == nil {
			warnUnknownKeys(path, stderr)
		}
		return cfg, err
	}
}

// baseRefEnv is set by GitHub, only on pull_request events, to the name of the
// branch the pull request targets. It is empty everywhere else.
const baseRefEnv = "GITHUB_BASE_REF"

// realOrchestrator wraps orchestrator.RunWithBase with the real scanners and
// repository. The base branch is read here, not in the orchestrator, and so is
// the accepted-findings file, which lives in the working directory.
func realOrchestrator(cfg config.Config) (orchestrator.Result, error) {
	acc, err := accept.Load(accept.FileName, time.Now())
	if err != nil {
		return orchestrator.Result{}, err
	}
	return orchestrator.RunWithAccepted(cfg, scanners.RunGitleaks, scanners.RunTrivy, new(gitrepo.Repo), os.Getenv(baseRefEnv), acc)
}

func newRootCmd() *cobra.Command {
	var cfgPath, sarifOutPath string

	cmd := &cobra.Command{
		Use:           "pipelineguard",
		Short:         "Orquesta escáneres de seguridad y consolida sus hallazgos en un reporte unificado",
		Version:       version,
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			writeFile := func(path string, data []byte) error {
				return os.WriteFile(path, data, 0o644)
			}
			warnGitleaksConfig(".", os.Stderr)
			code := runApp(cfgPath, sarifOutPath, loadConfigWarning(os.Stderr), realOrchestrator, writeFile, os.Stdout, os.Stderr)
			os.Exit(code)
			return nil
		},
	}

	cmd.Flags().StringVar(&cfgPath, "config", defaultConfigPath,
		"ruta al archivo de configuración .pipelineguard.yml")
	cmd.Flags().StringVar(&sarifOutPath, "sarif-output", "pipelineguard-results.sarif",
		"ruta donde se escribe el reporte SARIF")

	// Without this, adding a subcommand would also add `completion`.
	cmd.CompletionOptions.DisableDefaultCmd = true
	cmd.AddCommand(newCheckCmd(), newAcceptCmd(), newInitCmd(), newPrePushCmd())

	return cmd
}

func main() {
	if err := newRootCmd().Execute(); err != nil {
		// Reached only for flag-parsing / usage errors (RunE calls os.Exit itself).
		fmt.Fprintf(os.Stderr, "pipelineguard: %v\n", err)
		os.Exit(2)
	}
}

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
	"pipelineguard/internal/ignore"
	"pipelineguard/internal/parsers"
	"pipelineguard/internal/scanners"
)

// prePushRepo is what the pre-push review needs from git.
type prePushRepo interface {
	Root() (string, error)
	PushRange(remote string, refs []gitrepo.PushRef) (logOpts string, empty bool, err error)
}

// prePushDeps are the pieces runPrePush needs, injected so it can be tested
// without git or gitleaks.
type prePushDeps struct {
	repo       prePushRepo
	loadConfig func(string) (config.Config, error)
	// gitleaks scans the commits `git log <logOpts>` lists.
	gitleaks func(logOpts string) ([]byte, error)
	chdir    func(string) error
	// gitleaksConfig, when not nil, reports a gitleaks configuration without
	// rules (see scanners.GitleaksConfigProblem). It runs at the repository root.
	gitleaksConfig func() error
	// loadAccepted and now are optional: by default the file is read from disk
	// and the clock is time.Now.
	loadAccepted func(path string, now time.Time) (*accept.Set, error)
	now          func() time.Time
}

// maxPushPlaces is how many locations of the same secret are listed.
const maxPushPlaces = 3

const skipOnce = "Para saltarte la revisión solo esta vez: git push --no-verify"

// runPrePush reviews the secrets in the commits a push adds. It reads git's
// pre-push lines from stdin and writes only to stderr, and only when it has
// something to say. Exit codes: 0 fine, 1 new secrets, 2 the tool failed (the
// push is stopped too: a failure must never look like "nothing found").
func runPrePush(remote string, stdin io.Reader, deps prePushDeps, stderr io.Writer) int {
	say := func(format string, a ...any) { _, _ = fmt.Fprintf(stderr, format+"\n", a...) }
	toolFailure := func(err error) int {
		say("PipelineGuard no pudo revisar este push, así que no se revisó nada.")
		say("Motivo: %s", oneLineErr(err))
		say("%s", skipOnce)
		return 2
	}

	refs, err := gitrepo.ParsePushRefs(stdin)
	if err != nil {
		return toolFailure(err)
	}
	root, err := deps.repo.Root()
	if err != nil {
		return toolFailure(err)
	}
	if err := deps.chdir(root); err != nil {
		return toolFailure(err)
	}
	cfg, err := deps.loadConfig(filepath.Join(root, defaultConfigPath))
	if err != nil {
		return toolFailure(fmt.Errorf("loading %s: %w", defaultConfigPath, err))
	}
	ignored, err := ignore.New(cfg.IgnorePaths)
	if err != nil {
		return toolFailure(err)
	}
	loadAccepted, now := deps.loadAccepted, deps.now
	if loadAccepted == nil {
		loadAccepted = accept.Load
	}
	if now == nil {
		now = time.Now
	}
	// A broken file stops the push, as a broken config does: never read it as
	// "nothing accepted".
	accepted, err := loadAccepted(filepath.Join(root, accept.FileName), now())
	if err != nil {
		return toolFailure(err)
	}
	if !cfg.Scanners.Gitleaks {
		say("PipelineGuard: gitleaks está desactivado en %s, así que no se revisaron claves en este push.", defaultConfigPath)
		return 0
	}

	logOpts, empty, err := deps.repo.PushRange(remote, refs)
	if err != nil {
		return toolFailure(err)
	}
	if empty {
		return 0
	}

	if deps.gitleaksConfig != nil {
		if err := deps.gitleaksConfig(); err != nil {
			return toolFailure(err)
		}
	}
	raw, err := deps.gitleaks(logOpts)
	if err != nil {
		return toolFailure(err)
	}
	findings, err := parsers.ParseGitleaks(raw)
	if err != nil {
		return toolFailure(err)
	}
	var kept []parsers.Finding
	for _, f := range findings {
		if !ignored.Match(f.File) {
			kept = append(kept, f)
		}
	}
	if hidden := len(findings) - len(kept); hidden > 0 {
		say("PipelineGuard: se ignoraron %d hallazgo(s) por ignore_paths.", hidden)
	}
	kept, _ = dropAcceptedSecrets(kept, accepted)
	if line := accept.AcceptedLine(accepted.Hidden()); line != "" {
		say("PipelineGuard: %s", line)
	}
	if line := accept.ExpiredLine(accepted.Expired()); line != "" {
		say("PipelineGuard: %s", line)
	}
	if len(kept) == 0 {
		return 0
	}

	items := check.SecretItems(kept)
	say("PipelineGuard detuvo este push: hay %d clave(s) nueva(s)", len(items))
	for i, item := range items {
		say("\n  %d. %s", i+1, item.Title)
		for j, place := range item.Where {
			if j == maxPushPlaces {
				say("     … y %d lugar(es) más", len(item.Where)-maxPushPlaces)
				break
			}
			say("     %s", place)
		}
	}
	say("\nQué hacer:")
	say("  1. Si la clave ya estuvo en un lugar compartido, revócala y crea una nueva.")
	say("  2. Sácala del commit con `git commit --amend` o un rebase interactivo. Borrarla en un commit nuevo no basta: seguiría en el historial.")
	say("  3. Ejecuta `pipelineguard check` para ver la explicación completa.")
	say("\n%s", skipOnce)
	return 1
}

// dropAcceptedSecrets removes the findings whose key is accepted, and says how
// many.
func dropAcceptedSecrets(findings []parsers.Finding, acc *accept.Set) ([]parsers.Finding, int) {
	var kept []parsers.Finding
	for _, f := range findings {
		if !acc.Hide(accept.KeyFor(f)) {
			kept = append(kept, f)
		}
	}
	return kept, len(findings) - len(kept)
}

func newPrePushCmd() *cobra.Command {
	return &cobra.Command{
		Use:           "pre-push <nombre-remoto> <url-remoto>",
		Short:         "Lo llama el hook pre-push de git (no se usa a mano)",
		Hidden:        true,
		Args:          cobra.ExactArgs(2),
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(_ *cobra.Command, args []string) error {
			deps := prePushDeps{
				repo:       new(gitrepo.Repo),
				loadConfig: loadConfigWarning(os.Stderr),
				gitleaks:   scanners.RunGitleaksLog,
				chdir:      os.Chdir,

				gitleaksConfig: func() error { return scanners.GitleaksConfigProblem(".") },
			}
			os.Exit(runPrePush(args[0], os.Stdin, deps, os.Stderr))
			return nil
		},
	}
}

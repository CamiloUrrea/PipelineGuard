// Package orchestrator wires the individual pieces of PipelineGuard together:
// it runs the enabled scanners, normalizes and merges their findings, computes
// the risk score, renders the Markdown and SARIF reports, and asks
// internal/policy whether the build should fail.
//
// Scanners are passed in as functions rather than executed here on purpose: it
// keeps the whole connection flow testable without gitleaks/trivy installed.
// Actually shelling out to the real binaries is the job of cmd/pipelineguard.
package orchestrator

import (
	"fmt"

	"pipelineguard/internal/accept"
	"pipelineguard/internal/config"
	"pipelineguard/internal/ignore"
	"pipelineguard/internal/parsers"
	"pipelineguard/internal/policy"
	"pipelineguard/internal/report"
	"pipelineguard/internal/scoring"
)

// ScannerFunc produces the raw report bytes of a single scanner (the same bytes
// its CLI would write to stdout). An error means the scan itself failed and must
// be surfaced loudly — it is never equivalent to "no findings".
type ScannerFunc func() ([]byte, error)

// semgrepNotImplementedWarning is reported when cfg.Scanners.Semgrep is true.
const semgrepNotImplementedWarning = "scanners.semgrep está en true, pero semgrep no está implementado ni está en el roadmap: se ignora"

// shallowCloneNotice is reported when gitleaks ran on a shallow clone.
const shallowCloneNotice = "el repositorio es un clon superficial, así que gitleaks no revisó todo el historial. " +
	"Una clave borrada en un commit anterior puede seguir expuesta. " +
	"En GitHub Actions, agrega `fetch-depth: 0` a `actions/checkout`; en local, ejecuta `git fetch --unshallow`."

// baseUnresolvedNotice is reported when a base branch was given but git could
// not list the commits the pull request adds.
const baseUnresolvedNotice = "no se pudo comparar con la rama base, así que no se distingue entre claves nuevas y claves que ya estaban en el historial: todas cuentan como nuevas. " +
	"En GitHub Actions, agrega `fetch-depth: 0` a `actions/checkout`."

// noBaseWarning is reported when fail_on is "new" but no base branch is known.
const noBaseWarning = "fail_on=new, pero no hay rama base (solo se conoce en eventos pull_request): no se distingue entre claves nuevas y antiguas, así que todas cuentan como nuevas"

// Repo is what Run needs to know about the scanned git repository. It is
// implemented by gitrepo.Repo.
type Repo interface {
	// IsShallow reports whether part of the history is missing.
	IsShallow() (bool, error)
	// CurrentLine finds where the line introduced by commit is now; ok is false
	// when it is not in that file anymore.
	CurrentLine(file, commit string, line int) (current int, ok bool, err error)
	// CommitsSince lists the commits that HEAD has and the base branch does not:
	// the ones a pull request adds.
	CommitsSince(base string) (map[string]bool, error)
}

// Result is everything a PipelineGuard run produces.
type Result struct {
	Findings   []parsers.Finding
	Score      int
	Counts     map[string]int
	Markdown   string
	SARIF      []byte
	ShouldFail bool
	Reason     string
	// Warnings are non-fatal notices for the user (e.g. a config option that is
	// accepted but not implemented). They never change the outcome; the caller
	// decides where to print them (cmd/pipelineguard sends them to stderr).
	// Notices about something that could not be reviewed are in Markdown too.
	Warnings []string
}

// Run executes the enabled scanners and assembles the full Result.
//
// For each scanner: if its flag in cfg.Scanners is false the corresponding
// ScannerFunc is never called. If it is true and the ScannerFunc returns an
// error, or its output fails to parse, Run returns that error wrapped with
// context — it never swallows a scan failure as an empty result.
//
// repo is only asked about when gitleaks is enabled, since it is the only scanner
// that reads the history. A shallow clone is a warning, not an error; failing to
// read the repository at all is an error.
//
// Findings in a path matched by cfg.IgnorePaths (both scanners) are dropped
// before the score, the policy and both reports; how many is stated in the
// Markdown and in Warnings, because an ignored finding is not "no finding".
//
// cfg.Scanners.Semgrep is not implemented: setting it to true changes
// nothing in the result, but adds a notice to Result.Warnings.
func Run(cfg config.Config, runGitleaks, runTrivy ScannerFunc, repo Repo) (Result, error) {
	return RunWithBase(cfg, runGitleaks, runTrivy, repo, "")
}

// RunWithBase is Run for a pull request whose base branch is known (the caller
// reads it from the environment; this package never does). With a base, each
// gitleaks finding whose commit is not among the ones the pull request adds is
// marked Preexisting, so the report can tell old secrets from new ones and
// fail_on=new can ignore the old ones. An empty base classifies nothing.
//
// If the base cannot be resolved, nothing is classified (everything counts as
// new) and a coverage notice says so; it is never an error. On a shallow clone
// only the shallow notice is given, since the same missing history is the cause.
// trivy findings have no commit and are never Preexisting.
func RunWithBase(cfg config.Config, runGitleaks, runTrivy ScannerFunc, repo Repo, base string) (Result, error) {
	return RunWithAccepted(cfg, runGitleaks, runTrivy, repo, base, nil)
}

// RunWithAccepted is RunWithBase for a project with a .pipelineguard-accepted.yml.
// The caller loads the file (this package reads none) and passes it in; nil
// accepts nothing.
//
// A finding is dropped, one by one and before the classification, the score and
// the policy, only if its own key is accepted and not expired. How many were
// dropped is stated in the Markdown and in Warnings, and so is how many
// acceptances expired: a hidden finding is never "no finding".
func RunWithAccepted(cfg config.Config, runGitleaks, runTrivy ScannerFunc, repo Repo, base string, acc *accept.Set) (Result, error) {
	var findings []parsers.Finding
	var warnings []string
	var coverageNotices []string

	ignored, err := ignore.New(cfg.IgnorePaths)
	if err != nil {
		return Result{}, fmt.Errorf("invalid ignore_paths: %w", err)
	}
	ignoredCount := 0

	if cfg.Scanners.Semgrep {
		warnings = append(warnings, semgrepNotImplementedWarning)
	}

	if cfg.Scanners.Gitleaks {
		raw, err := runGitleaks()
		if err != nil {
			return Result{}, fmt.Errorf("running gitleaks scanner: %w", err)
		}
		parsed, err := parsers.ParseGitleaks(raw)
		if err != nil {
			return Result{}, fmt.Errorf("parsing gitleaks output: %w", err)
		}
		shallow, err := repo.IsShallow()
		if err != nil {
			return Result{}, fmt.Errorf("checking the git history: %w", err)
		}
		if shallow {
			coverageNotices = append(coverageNotices, shallowCloneNotice)
		}
		parsed = dropIgnored(parsed, ignored, &ignoredCount)
		parsed = dropAccepted(parsed, acc)
		if base != "" && !shallow {
			if commits, err := repo.CommitsSince(base); err != nil {
				coverageNotices = append(coverageNotices, baseUnresolvedNotice)
				warnings = append(warnings, fmt.Sprintf("no se pudo listar los commits del PR frente a %q: %v", base, err))
			} else {
				markPreexisting(parsed, commits)
			}
		}
		locateInHead(parsed, repo)
		findings = append(findings, parsed...)
	}

	if cfg.Scanners.Trivy {
		raw, err := runTrivy()
		if err != nil {
			return Result{}, fmt.Errorf("running trivy scanner: %w", err)
		}
		parsed, err := parsers.ParseTrivy(raw)
		if err != nil {
			return Result{}, fmt.Errorf("parsing trivy output: %w", err)
		}
		parsed = dropIgnored(parsed, ignored, &ignoredCount)
		findings = append(findings, dropAccepted(parsed, acc)...)
	}

	if cfg.FailOn == config.FailOnNew && base == "" {
		warnings = append(warnings, noBaseWarning)
	}

	warnings = append(warnings, coverageNotices...)
	if ignoredCount > 0 {
		warnings = append(warnings, fmt.Sprintf("se ignoraron %d hallazgo(s) por ignore_paths", ignoredCount))
	}

	if line := accept.AcceptedLine(acc.Hidden()); line != "" {
		warnings = append(warnings, line)
	}
	if line := accept.ExpiredLine(acc.Expired()); line != "" {
		warnings = append(warnings, line)
	}

	score := scoring.ComputeScore(findings, cfg.SeverityWeights)
	counts := scoring.CountBySeverity(findings)
	markdown := report.GenerateMarkdownWith(findings, score, counts, coverageNotices, report.Options{
		IgnoredByPath:   ignoredCount,
		Accepted:        acc.Hidden(),
		AcceptedExpired: acc.Expired(),
	})

	sarifBytes, err := report.GenerateSARIF(findings)
	if err != nil {
		return Result{}, fmt.Errorf("generating SARIF report: %w", err)
	}

	shouldFail, reason := policy.ShouldFail(findings, cfg)

	return Result{
		Findings:   findings,
		Score:      score,
		Counts:     counts,
		Markdown:   markdown,
		SARIF:      sarifBytes,
		ShouldFail: shouldFail,
		Reason:     reason,
		Warnings:   warnings,
	}, nil
}

// markPreexisting flags, in place, the findings committed outside prCommits.
// Findings without a commit cannot be classified and stay as they are.
func markPreexisting(findings []parsers.Finding, prCommits map[string]bool) {
	for i := range findings {
		f := &findings[i]
		f.Preexisting = f.Commit != "" && !prCommits[f.Commit]
	}
}

// locateInHead updates, in place, findings that gitleaks located in some past
// commit so they point to where that line is at HEAD, or marks them LineGone.
// When git cannot tell, the finding keeps the location gitleaks reported.
func locateInHead(findings []parsers.Finding, repo Repo) {
	for i := range findings {
		f := &findings[i]
		if f.Commit == "" {
			continue
		}
		line, ok, err := repo.CurrentLine(f.File, f.Commit, f.Line)
		switch {
		case err != nil:
			continue
		case ok:
			f.Line = line
		default:
			f.LineGone = true
		}
	}
}

// dropAccepted returns the findings whose key is not accepted. The Set counts
// the ones it hides. A finding without a key is always kept.
func dropAccepted(findings []parsers.Finding, acc *accept.Set) []parsers.Finding {
	kept := findings[:0:0]
	for _, f := range findings {
		if !acc.Hide(accept.KeyFor(f)) {
			kept = append(kept, f)
		}
	}
	return kept
}

// dropIgnored returns the findings whose file is not matched by ignored, and adds
// the number it dropped to *count.
func dropIgnored(findings []parsers.Finding, ignored ignore.Matcher, count *int) []parsers.Finding {
	kept := findings[:0:0]
	for _, f := range findings {
		if ignored.Match(f.File) {
			*count++
			continue
		}
		kept = append(kept, f)
	}
	return kept
}

// Package check reviews a project on the developer's machine before publishing
// it. It runs the same scanners as the GitHub Action, plus the work that is not
// committed yet, and turns the findings into a short list of things to fix.
//
// Its main rule: whatever could not be reviewed is always listed. A failed step
// never looks like a step with nothing to report.
package check

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"pipelineguard/internal/accept"
	"pipelineguard/internal/config"
	"pipelineguard/internal/gitrepo"
	"pipelineguard/internal/ignore"
	"pipelineguard/internal/parsers"
	"pipelineguard/internal/scanners"
)

// Repo is what the check needs from the git repository. It is implemented by
// gitrepo.Repo.
type Repo interface {
	IsShallow() (bool, error)
	CurrentLine(file, commit string, line int) (current int, ok bool, err error)
	Files() (tracked, untracked []string, err error)
	WorktreeIndex() (path string, cleanup func(), err error)
	// Gitlinks lists the submodules, relative to the repository root.
	Gitlinks() ([]string, error)
}

// Scanners are the external tools, injected so the flow can be tested without
// them. All of them return the raw JSON report.
type Scanners struct {
	GitleaksHistory  func() ([]byte, error)
	GitleaksStaged   func() ([]byte, error)
	GitleaksWorktree func(indexFile string) ([]byte, error)
	Trivy            func() ([]byte, error)
	// GitleaksConfig, when not nil, reports a gitleaks configuration that would
	// leave gitleaks without rules. See scanners.GitleaksConfigProblem.
	GitleaksConfig func() error
	// ReadFile reads a project file for the browser area. It must return
	// ErrTooLarge and ErrNotRegular for files it does not read, and an error
	// satisfying os.ErrNotExist for a file that is gone. See ReadProjectFile.
	ReadFile func(path string) ([]byte, error)
}

// Item is one problem, already explained for someone without a security
// background. It never contains the value of a secret.
type Item struct {
	Severity string
	Title    string
	// Where lists every place the problem was found, most useful first.
	Where []string
	Why   string
	// Fix is the ordered list of steps to solve it.
	Fix []string
	// Keys identify, one by one, the findings behind the item (see
	// accept.KeyFor). They never hold a secret.
	Keys []string
	// ID is what `pipelineguard accept` takes. Empty when no finding has a key,
	// which means the item cannot be accepted.
	ID string
}

// Gap is something that was not reviewed.
type Gap struct {
	What string
	Why  string
	// Failed is true when a step that should have run did not: the result cannot
	// be trusted as complete. Otherwise it is a known limit of the review.
	Failed bool
}

// Result is the outcome of a check.
type Result struct {
	// Blocking items reach the configured fail_threshold.
	Blocking []Item
	// Review items are worth a look but do not reach the threshold.
	Review []Item
	// Clean lists what was fully reviewed without finding anything.
	Clean []string
	// Gaps lists what was not reviewed.
	Gaps []Gap
	// Ignored counts what ignore_paths hid (findings, sensitive files and
	// dependency gaps). An area whose only findings were ignored is neither
	// clean nor listed, so this number is the only trace of them.
	Ignored int
	// Accepted counts the findings that .pipelineguard-accepted.yml hid. As with
	// Ignored, an area whose only findings were accepted is neither clean nor
	// listed.
	Accepted int
	// AcceptedExpired counts the expired acceptances whose findings are shown
	// again.
	AcceptedExpired int
}

// Failed reports whether some step that should have run did not.
func (r Result) Failed() bool {
	for _, g := range r.Gaps {
		if g.Failed {
			return true
		}
	}
	return false
}

// Names of the areas of the review, as shown to the user.
const (
	areaHistory = "Claves en el historial de git"
	areaPending = "Claves en cambios sin commit y archivos nuevos"
	areaFiles   = "Archivos .env y de claves"
	areaDeps    = "Vulnerabilidades en dependencias"
)

const disabledReason = "está desactivado en la configuración"

// Run performs the whole review. It never stops at the first failure: each area
// is independent, and a failed one becomes a Gap.
//
// Whatever cfg.IgnorePaths matches is left out of every area (secrets, sensitive
// files, dependencies and dependency gaps) and counted in Result.Ignored.
func Run(cfg config.Config, repo Repo, sc Scanners) Result {
	return RunWithAccepted(cfg, repo, sc, nil)
}

// RunWithAccepted is Run for a project with accepted findings. Each finding is
// hidden only if its own key is accepted and not expired, and that happens
// before the findings are grouped into items, scored or compared to the
// threshold: an item with some accepted findings keeps showing the rest. Hidden
// findings are counted in Result.Accepted. A nil acc accepts nothing.
func RunWithAccepted(cfg config.Config, repo Repo, sc Scanners, acc *accept.Set) Result {
	var res Result
	var items []Item

	ignored, err := ignore.New(cfg.IgnorePaths)
	if err != nil {
		// Config.Load rejects this, so it only happens with a hand-built Config.
		// Never review with a half-understood ignore list.
		res.Gaps = append(res.Gaps, Gap{What: "ignore_paths", Why: reason(err), Failed: true})
		ignored = ignore.Matcher{}
	}

	tracked, untracked, repoErr := repo.Files()

	// area records the outcome of one area: a gap, a clean area or its items.
	// hidden is how many of its findings ignore_paths removed and accepted how
	// many were accepted: an area that only had those is not "clean".
	area := func(name string, found []Item, hidden, accepted int, err error) {
		res.Ignored += hidden
		res.Accepted += accepted
		switch {
		case err != nil:
			res.Gaps = append(res.Gaps, Gap{What: name, Why: reason(err), Failed: true})
		case len(found) == 0 && hidden == 0 && accepted == 0:
			res.Clean = append(res.Clean, name)
		}
		items = append(items, found...)
	}
	// sensitive lists the sensitive files that neither ignore_paths nor an
	// acceptance hides.
	sensitive := func() (items []Item, hidden, accepted int) {
		keptTracked, n1 := dropIgnoredFiles(tracked, ignored)
		keptUntracked, n2 := dropIgnoredFiles(untracked, ignored)
		keptTracked, a1 := dropAcceptedFiles(keptTracked, acc)
		keptUntracked, a2 := dropAcceptedFiles(keptUntracked, acc)
		return sensitiveFiles(keptTracked, keptUntracked), n1 + n2, a1 + a2
	}

	var cfgProblem error
	if sc.GitleaksConfig != nil && cfg.Scanners.Gitleaks {
		cfgProblem = sc.GitleaksConfig()
	}

	switch {
	case repoErr != nil:
		// Without git there is no history, no ignore rules and no pending work.
		res.Gaps = append(res.Gaps, Gap{
			What:   "Claves y archivos sensibles",
			Why:    noRepositoryReason(repoErr),
			Failed: true,
		})
	case !cfg.Scanners.Gitleaks:
		res.Gaps = append(res.Gaps, Gap{What: areaHistory, Why: "gitleaks " + disabledReason},
			Gap{What: areaPending, Why: "gitleaks " + disabledReason})
		found, hidden, accepted := sensitive()
		area(areaFiles, found, hidden, accepted, nil)
	case cfgProblem != nil:
		// Scanning would "find nothing" for the wrong reason.
		why := oneLine(cfgProblem.Error())
		res.Gaps = append(res.Gaps, Gap{What: areaHistory, Why: why, Failed: true},
			Gap{What: areaPending, Why: why, Failed: true})
		found, hidden, accepted := sensitive()
		area(areaFiles, found, hidden, accepted, nil)
	default:
		history, shallow, err := scanHistory(repo, sc)
		history, hiddenHistory := dropIgnored(history, ignored)
		history, acceptedHistory := dropAccepted(history, acc)
		if err == nil && shallow {
			res.Gaps = append(res.Gaps, Gap{
				What: "Parte del historial de git",
				Why:  "el repositorio es un clon superficial. Una clave borrada en un commit anterior puede seguir expuesta. Ejecuta `git fetch --unshallow` y repite la revisión",
			})
			// The part that was read is not worth a "clean" line of its own.
			res.Ignored += hiddenHistory
			res.Accepted += acceptedHistory
			items = append(items, secretItems(history)...)
		} else {
			area(areaHistory, secretItems(history), hiddenHistory, acceptedHistory, err)
		}

		pending, err := scanPending(repo, sc)
		pending, hiddenPending := dropIgnored(pending, ignored)
		pending, acceptedPending := dropAccepted(pending, acc)
		area(areaPending, secretItems(pending), hiddenPending, acceptedPending, err)
		found, hidden, accepted := sensitive()
		area(areaFiles, found, hidden, accepted, nil)
	}

	if !cfg.Scanners.Trivy {
		res.Gaps = append(res.Gaps, Gap{What: areaDeps, Why: "trivy " + disabledReason})
	} else {
		deps, err := scan(sc.Trivy, parsers.ParseTrivy)
		deps, hiddenDeps := dropIgnored(deps, ignored)
		deps, acceptedDeps := dropAccepted(deps, acc)
		var gaps []Gap
		switch {
		case err != nil: // the failure itself is the gap
		case repoErr != nil:
			gaps = []Gap{{What: "Dependencias sin versiones fijas", Why: "sin un repositorio de git no puedo comprobar si falta algún archivo que trivy necesita"}}
		default:
			var hiddenGaps int
			gaps, hiddenGaps = dependencyGapsIgnoring(slices.Concat(tracked, untracked), ignored)
			hiddenDeps += hiddenGaps
		}
		// With gaps, "nothing found" is not the same as "nothing there".
		if err != nil || len(deps) > 0 || len(gaps) == 0 {
			area(areaDeps, dependencyItems(deps), hiddenDeps, acceptedDeps, err)
		} else {
			res.Ignored += hiddenDeps
			res.Accepted += acceptedDeps
		}
		res.Gaps = append(res.Gaps, gaps...)
	}

	// A repo.Files failure is already a gap above: there is nothing to read.
	if repoErr == nil {
		res.Gaps = append(res.Gaps, submoduleGaps(repo, ignored)...)
		browser := browserSecretsAccepting(slices.Concat(tracked, untracked), ignored, acc, sc.ReadFile)
		res.Gaps = append(res.Gaps, browser.gaps...)
		if browser.examined > 0 && len(browser.gaps) == 0 {
			area(areaBrowser, browser.items, browser.hidden, browser.accepted, nil)
		} else {
			res.Ignored += browser.hidden
			res.Accepted += browser.accepted
			items = append(items, browser.items...)
		}
	}

	// IDs are the same on every run for the same findings; they only grow when
	// two different items of this run would share them.
	keySets := make([][]string, len(items))
	for i, item := range items {
		keySets[i] = item.Keys
	}
	for i, id := range accept.IDs(keySets) {
		items[i].ID = id
		// The advice is written before the ID is known.
		for j, step := range items[i].Fix {
			items[i].Fix[j] = strings.ReplaceAll(step, idPlaceholder, id)
		}
	}
	res.AcceptedExpired = acc.Expired()

	threshold := parsers.SeverityRank(cfg.FailThreshold)
	for _, item := range items {
		if parsers.SeverityRank(item.Severity) >= threshold {
			res.Blocking = append(res.Blocking, item)
		} else {
			res.Review = append(res.Review, item)
		}
	}
	sortBySeverity(res.Blocking)
	sortBySeverity(res.Review)
	return res
}

// maxSubmodules is how many submodules a gap names.
const maxSubmodules = 3

// submoduleGaps says that the content of the submodules was not reviewed: git
// only holds a commit id for them. Submodules that ignore_paths covers are not
// mentioned.
func submoduleGaps(repo Repo, ignored ignore.Matcher) []Gap {
	const what = "Contenido de los submódulos"
	links, err := repo.Gitlinks()
	if err != nil {
		return []Gap{{What: what, Why: "no pude comprobar si el proyecto tiene submódulos. " + oneLine(err.Error()), Failed: true}}
	}
	var shown []string
	total := 0
	for _, link := range links {
		// A folder pattern such as "vendor/lib/" matches what is inside it.
		if ignored.Match(link) || ignored.Match(link+"/x") {
			continue
		}
		total++
		if len(shown) < maxSubmodules {
			shown = append(shown, oneLine(link))
		}
	}
	if total == 0 {
		return nil
	}
	list := strings.Join(shown, ", ")
	if total > len(shown) {
		list += fmt.Sprintf(" y %d más", total-len(shown))
	}
	return []Gap{{
		What: what,
		Why:  "el proyecto tiene submódulos (" + list + ") y su contenido no se revisa. Ejecuta `pipelineguard check` dentro de cada uno",
	}}
}

// dropIgnored returns the findings that ignored does not match, and how many it
// removed.
func dropIgnored(findings []parsers.Finding, ignored ignore.Matcher) ([]parsers.Finding, int) {
	var kept []parsers.Finding
	for _, f := range findings {
		if !ignored.Match(f.File) {
			kept = append(kept, f)
		}
	}
	return kept, len(findings) - len(kept)
}

// dropAccepted returns the findings whose key is not accepted, and how many it
// removed. A finding without a key is always kept.
func dropAccepted(findings []parsers.Finding, acc *accept.Set) ([]parsers.Finding, int) {
	var kept []parsers.Finding
	for _, f := range findings {
		if !acc.Hide(accept.KeyFor(f)) {
			kept = append(kept, f)
		}
	}
	return kept, len(findings) - len(kept)
}

// dropAcceptedFiles is dropAccepted for file names. Like dropIgnoredFiles it
// only counts the files that would have been reported.
func dropAcceptedFiles(files []string, acc *accept.Set) (kept []string, hidden int) {
	for _, f := range files {
		switch {
		case !isSensitive(f):
			kept = append(kept, f)
		case acc.Hide(accept.FileKey(f)):
			hidden++
		default:
			kept = append(kept, f)
		}
	}
	return kept, hidden
}

// dropIgnoredFiles is dropIgnored for file names. It only counts the files that
// would have been reported, so the number means "findings hidden".
func dropIgnoredFiles(files []string, ignored ignore.Matcher) (kept []string, hidden int) {
	for _, f := range files {
		switch {
		case !ignored.Match(f):
			kept = append(kept, f)
		case isSensitive(f):
			hidden++
		}
	}
	return kept, hidden
}

func scan(run func() ([]byte, error), parse func([]byte) ([]parsers.Finding, error)) ([]parsers.Finding, error) {
	raw, err := run()
	if err != nil {
		return nil, err
	}
	return parse(raw)
}

// scanHistory looks for secrets in every commit and finds where they are now.
func scanHistory(repo Repo, sc Scanners) (findings []parsers.Finding, shallow bool, err error) {
	findings, err = scan(sc.GitleaksHistory, parsers.ParseGitleaks)
	if err != nil {
		return nil, false, err
	}
	shallow, err = repo.IsShallow()
	if err != nil {
		return nil, false, err
	}
	for i := range findings {
		f := &findings[i]
		line, ok, err := repo.CurrentLine(f.File, f.Commit, f.Line)
		switch {
		case err != nil: // unknown: keep what gitleaks reported
		case ok:
			f.Line = line
		default:
			f.LineGone = true
		}
	}
	return findings, shallow, nil
}

// scanPending looks for secrets in staged changes, unstaged changes and
// untracked files.
func scanPending(repo Repo, sc Scanners) ([]parsers.Finding, error) {
	staged, err := scan(sc.GitleaksStaged, parsers.ParseGitleaks)
	if err != nil {
		return nil, fmt.Errorf("cambios preparados: %w", err)
	}

	index, cleanup, err := repo.WorktreeIndex()
	if err != nil {
		return nil, err
	}
	defer cleanup()
	worktree, err := scan(func() ([]byte, error) { return sc.GitleaksWorktree(index) }, parsers.ParseGitleaks)
	if err != nil {
		return nil, fmt.Errorf("cambios sin preparar: %w", err)
	}
	return append(staged, worktree...), nil
}

// noRepositoryReason explains why git could not read the repository. For the
// two common cases only our own sentence is shown; any other error keeps git's
// detail, because the user needs it (for instance "dubious ownership").
func noRepositoryReason(err error) string {
	switch {
	case errors.Is(err, gitrepo.ErrNotRepository):
		return oneLine(err.Error()) + ". Si el proyecto aún no usa git, ejecuta `git init` y repite la revisión"
	case errors.Is(err, gitrepo.ErrNoWorkTree):
		return oneLine(err.Error())
	}
	return "git no pudo leer un repositorio en esta carpeta. Si el proyecto aún no usa git, ejecuta `git init` y repite la revisión. " + oneLine(err.Error())
}

// reason turns an error into something the user can act on.
func reason(err error) string {
	if errors.Is(err, scanners.ErrNotInstalled) {
		return oneLine(err.Error())
	}
	return "la herramienta falló: " + oneLine(err.Error())
}

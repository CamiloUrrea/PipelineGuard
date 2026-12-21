package orchestrator

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"pipelineguard/internal/accept"
	"pipelineguard/internal/config"
	"pipelineguard/internal/parsers"
	"pipelineguard/internal/policy"
)

const gitleaksJSON = `[
  {"Description": "Generic API Key", "StartLine": 12, "File": "config/settings.py", "RuleID": "generic-api-key"}
]`

const trivyJSON = `{
  "Results": [
    {
      "Target": "go.sum",
      "Vulnerabilities": [
        {"VulnerabilityID": "CVE-2024-1", "PkgName": "p", "InstalledVersion": "1.0.0", "Title": "boom", "Severity": "HIGH"}
      ]
    }
  ]
}`

// bytesFunc returns a ScannerFunc yielding fixed bytes and no error.
func bytesFunc(b string) ScannerFunc {
	return func() ([]byte, error) { return []byte(b), nil }
}

// errFunc returns a ScannerFunc that always fails.
func errFunc(err error) ScannerFunc {
	return func() ([]byte, error) { return nil, err }
}

// mustNotCall fails the test if the scanner is ever invoked.
func mustNotCall(t *testing.T) ScannerFunc {
	t.Helper()
	return func() ([]byte, error) {
		t.Fatal("scanner was called but should have been disabled")
		return nil, nil
	}
}

// fakeRepo is a Repo with fixed answers. Lines maps "file@commit:line" to the
// current line; a missing key means the line is gone.
type fakeRepo struct {
	shallow    bool
	shallowErr error
	lines      map[string]int
	lineErr    error
	// prCommits are the commits CommitsSince reports; commitsErr makes it fail.
	prCommits  map[string]bool
	commitsErr error
}

func (r fakeRepo) IsShallow() (bool, error) { return r.shallow, r.shallowErr }

func (r fakeRepo) CurrentLine(file, commit string, line int) (int, bool, error) {
	n, ok := r.lines[fmt.Sprintf("%s@%s:%d", file, commit, line)]
	return n, ok, r.lineErr
}

func (r fakeRepo) CommitsSince(string) (map[string]bool, error) {
	return r.prCommits, r.commitsErr
}

// fullRepo is a repository with its whole history.
var fullRepo = fakeRepo{}

func cfgWith(gitleaks, trivy bool) config.Config {
	c := config.DefaultConfig()
	c.Scanners.Gitleaks = gitleaks
	c.Scanners.Trivy = trivy
	c.Scanners.Semgrep = false
	return c
}

func TestRun_BothScannersCombineFindings(t *testing.T) {
	res, err := Run(cfgWith(true, true), bytesFunc(gitleaksJSON), bytesFunc(trivyJSON), fullRepo)
	require.NoError(t, err)

	require.Len(t, res.Findings, 2)

	tools := map[string]int{}
	for _, f := range res.Findings {
		tools[f.Tool]++
	}
	assert.Equal(t, 1, tools["gitleaks"])
	assert.Equal(t, 1, tools["trivy"])

	assert.Equal(t, map[string]int{"CRITICAL": 1, "HIGH": 1}, res.Counts)
	assert.Contains(t, res.Markdown, "Risk Score:")
	assert.NotEmpty(t, res.SARIF)
	assert.NotEmpty(t, res.Reason)
}

func TestRun_GitleaksDisabledNeverCallsScanner(t *testing.T) {
	called := false
	spyGitleaks := func() ([]byte, error) {
		called = true
		return []byte(gitleaksJSON), nil
	}

	res, err := Run(cfgWith(false, true), spyGitleaks, bytesFunc(trivyJSON), fullRepo)
	require.NoError(t, err)

	assert.False(t, called, "runGitleaks must not be invoked when disabled")
	for _, f := range res.Findings {
		assert.NotEqual(t, "gitleaks", f.Tool, "no gitleaks findings expected")
	}
	require.Len(t, res.Findings, 1)
	assert.Equal(t, "trivy", res.Findings[0].Tool)
}

func TestRun_TrivyDisabledNeverCallsScanner(t *testing.T) {
	called := false
	spyTrivy := func() ([]byte, error) {
		called = true
		return []byte(trivyJSON), nil
	}

	res, err := Run(cfgWith(true, false), bytesFunc(gitleaksJSON), spyTrivy, fullRepo)
	require.NoError(t, err)

	assert.False(t, called, "runTrivy must not be invoked when disabled")
	for _, f := range res.Findings {
		assert.NotEqual(t, "trivy", f.Tool, "no trivy findings expected")
	}
	require.Len(t, res.Findings, 1)
	assert.Equal(t, "gitleaks", res.Findings[0].Tool)
}

func TestRun_GitleaksScanErrorIsSurfaced(t *testing.T) {
	sentinel := errors.New("gitleaks exited 2")

	res, err := Run(cfgWith(true, true), errFunc(sentinel), mustNotCall(t), fullRepo)

	require.Error(t, err)
	assert.ErrorIs(t, err, sentinel)
	assert.Contains(t, err.Error(), "gitleaks")
	assert.Equal(t, Result{}, res, "no silent empty result on scan failure")
}

func TestRun_GitleaksMalformedJSONIsError(t *testing.T) {
	assert.NotPanics(t, func() {
		res, err := Run(cfgWith(true, false), bytesFunc("{not json"), mustNotCall(t), fullRepo)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "gitleaks")
		assert.Equal(t, Result{}, res)
	})
}

func TestRun_TrivyScanErrorIsSurfaced(t *testing.T) {
	sentinel := errors.New("trivy exited 1")

	// gitleaks disabled so trivy is the only scanner run.
	_, err := Run(cfgWith(false, true), mustNotCall(t), errFunc(sentinel), fullRepo)

	require.Error(t, err)
	assert.ErrorIs(t, err, sentinel)
	assert.Contains(t, err.Error(), "trivy")
}

func TestRun_BothScannersDisabled(t *testing.T) {
	res, err := Run(cfgWith(false, false), mustNotCall(t), mustNotCall(t), fullRepo)
	require.NoError(t, err)

	assert.Empty(t, res.Findings)
	assert.Equal(t, 0, res.Score)
	assert.Empty(t, res.Counts)
	assert.NotEmpty(t, res.SARIF, "SARIF is still a valid empty document")
	assert.NotEmpty(t, res.Reason)
}

func TestRun_SemgrepFlagIgnored(t *testing.T) {
	c := cfgWith(false, false)
	c.Scanners.Semgrep = true // must be ignored, not an error

	res, err := Run(c, mustNotCall(t), mustNotCall(t), fullRepo)
	require.NoError(t, err)
	assert.Empty(t, res.Findings)
	assert.False(t, res.ShouldFail)
	require.Len(t, res.Warnings, 1, "the user must be told semgrep is ignored")
	assert.Contains(t, res.Warnings[0], "semgrep")
	assert.Contains(t, res.Warnings[0], "se ignora")
}

func TestRun_SemgrepFalseNoWarnings(t *testing.T) {
	res, err := Run(cfgWith(false, false), mustNotCall(t), mustNotCall(t), fullRepo)
	require.NoError(t, err)
	assert.Empty(t, res.Warnings)
}

func TestRun_EnforceShouldFailMatchesPolicy(t *testing.T) {
	c := cfgWith(true, true)
	c.Enforce = true
	c.FailThreshold = "HIGH"

	res, err := Run(c, bytesFunc(gitleaksJSON), bytesFunc(trivyJSON), fullRepo)
	require.NoError(t, err)

	wantFail, wantReason := policy.ShouldFail(res.Findings, c)
	assert.True(t, res.ShouldFail)
	assert.Equal(t, wantFail, res.ShouldFail)
	assert.Equal(t, wantReason, res.Reason)
}

func TestRun_EnforceBelowThresholdDoesNotFail(t *testing.T) {
	c := cfgWith(false, true)
	c.Enforce = true
	c.FailThreshold = "CRITICAL"

	// trivy fixture only has a HIGH finding, below the CRITICAL threshold.
	res, err := Run(c, mustNotCall(t), bytesFunc(trivyJSON), fullRepo)
	require.NoError(t, err)

	assert.False(t, res.ShouldFail)
	assert.NotEmpty(t, res.Reason)

	// Sanity check the finding really is a parsers.Finding of severity HIGH.
	require.Len(t, res.Findings, 1)
	assert.Equal(t, "HIGH", res.Findings[0].Severity)
	assert.IsType(t, parsers.Finding{}, res.Findings[0])
}

func TestRun_ShallowCloneIsReportedEverywhere(t *testing.T) {
	c := cfgWith(true, false)
	c.Enforce = true

	res, err := Run(c, bytesFunc("[]"), mustNotCall(t), fakeRepo{shallow: true})
	require.NoError(t, err, "a shallow clone must not break existing @v1 users")

	assert.False(t, res.ShouldFail)
	require.Len(t, res.Warnings, 1)
	assert.Contains(t, res.Warnings[0], "fetch-depth: 0")
	assert.Contains(t, res.Markdown, "Revisión incompleta")
	assert.Contains(t, res.Markdown, "fetch-depth: 0")
	assert.NotContains(t, res.Markdown, "✅")
}

func TestRun_UnreadableRepoIsAnError(t *testing.T) {
	sentinel := errors.New("not a git repository")

	res, err := Run(cfgWith(true, false), bytesFunc("[]"), mustNotCall(t), fakeRepo{shallowErr: sentinel})
	require.ErrorIs(t, err, sentinel)
	assert.Equal(t, Result{}, res)
}

func TestRun_RepoIsNotReadWithoutGitleaks(t *testing.T) {
	broken := fakeRepo{shallowErr: errors.New("not a git repository")}

	// trivy does not need git: it must keep working outside a repository.
	res, err := Run(cfgWith(false, true), mustNotCall(t), bytesFunc(trivyJSON), broken)
	require.NoError(t, err)
	assert.Empty(t, res.Warnings)
}

func TestRun_LocatesGitleaksFindingsInHead(t *testing.T) {
	raw := `[
	  {"Description": "moved", "StartLine": 2, "File": "a.py", "RuleID": "r", "Commit": "c1"},
	  {"Description": "gone", "StartLine": 5, "File": "b.py", "RuleID": "r", "Commit": "c2"}
	]`
	repo := fakeRepo{lines: map[string]int{"a.py@c1:2": 9}}

	res, err := Run(cfgWith(true, false), bytesFunc(raw), mustNotCall(t), repo)
	require.NoError(t, err)
	require.Len(t, res.Findings, 2)
	assert.Equal(t, 9, res.Findings[0].Line)
	assert.False(t, res.Findings[0].LineGone)
	assert.Equal(t, 5, res.Findings[1].Line)
	assert.True(t, res.Findings[1].LineGone)

	// If git cannot tell, nothing is claimed about the line.
	repo.lineErr = errors.New("git failed")
	res, err = Run(cfgWith(true, false), bytesFunc(raw), mustNotCall(t), repo)
	require.NoError(t, err)
	assert.Equal(t, 2, res.Findings[0].Line)
	assert.False(t, res.Findings[1].LineGone)
}

const twoToolsJSON = `[
  {"Description": "a", "StartLine": 1, "File": "testdata/a.py", "RuleID": "r", "Commit": "c1"},
  {"Description": "b", "StartLine": 2, "File": "src/b.py", "RuleID": "r", "Commit": "c2"}
]`

const trivyTwoFilesJSON = `{
  "Results": [
    {"Target": "vendor/go.sum", "Vulnerabilities": [
      {"VulnerabilityID": "CVE-1", "PkgName": "p", "InstalledVersion": "1.0.0", "Title": "boom", "Severity": "CRITICAL"}]},
    {"Target": "go.sum", "Vulnerabilities": [
      {"VulnerabilityID": "CVE-2", "PkgName": "q", "InstalledVersion": "1.0.0", "Title": "boom", "Severity": "LOW"}]}
  ]
}`

func TestRun_IgnorePathsDropsFindingsOfBothScanners(t *testing.T) {
	c := cfgWith(true, true)
	c.Enforce = true
	c.IgnorePaths = []string{"testdata/", "vendor"}

	res, err := Run(c, bytesFunc(twoToolsJSON), bytesFunc(trivyTwoFilesJSON), fullRepo)

	require.NoError(t, err)
	require.Len(t, res.Findings, 2)
	assert.Equal(t, "src/b.py", res.Findings[0].File)
	assert.Equal(t, "go.sum", res.Findings[1].File)
	assert.NotContains(t, res.Markdown, "testdata/a.py")
	assert.NotContains(t, res.Markdown, "vendor/go.sum")
	assert.NotContains(t, string(res.SARIF), "testdata/a.py")
	assert.NotContains(t, string(res.SARIF), "vendor/go.sum")
	assert.Contains(t, res.Markdown, "> ℹ️ Se ignoraron 2 hallazgo(s) por ignore_paths.")
	assert.Contains(t, res.Warnings, "se ignoraron 2 hallazgo(s) por ignore_paths")
	// The ignored findings (a gitleaks one and a trivy CRITICAL) must not count
	// for the counts or the policy: only src/b.py is CRITICAL now.
	assert.Equal(t, 1, res.Counts["LOW"])
	assert.Equal(t, 1, res.Counts["CRITICAL"])
	assert.True(t, res.ShouldFail)
	assert.Contains(t, res.Reason, "1 hallazgo(s)")
}

func TestRun_IgnorePathsEverythingIgnoredIsNotAllClear(t *testing.T) {
	c := cfgWith(true, false)
	c.IgnorePaths = []string{"testdata/", "src/"}

	res, err := Run(c, bytesFunc(twoToolsJSON), mustNotCall(t), fullRepo)

	require.NoError(t, err)
	assert.Empty(t, res.Findings)
	assert.Contains(t, res.Markdown, "Se ignoraron 2 hallazgo(s)")
	assert.NotContains(t, res.Markdown, "✅")
}

func TestRun_NothingIgnoredAddsNoOutput(t *testing.T) {
	c := cfgWith(true, false)
	c.IgnorePaths = []string{"nowhere/"}

	res, err := Run(c, bytesFunc(twoToolsJSON), mustNotCall(t), fullRepo)
	base, err2 := Run(cfgWith(true, false), bytesFunc(twoToolsJSON), mustNotCall(t), fullRepo)

	require.NoError(t, err)
	require.NoError(t, err2)
	assert.Equal(t, base.Markdown, res.Markdown)
	assert.Equal(t, base.Warnings, res.Warnings)
}

func TestRun_InvalidIgnorePathsIsAnError(t *testing.T) {
	c := cfgWith(true, false)
	c.IgnorePaths = []string{"!x"}

	_, err := Run(c, mustNotCall(t), mustNotCall(t), fullRepo)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "!x")
}

const mixedAgeJSON = `[
  {"Description": "old", "StartLine": 1, "File": "old.py", "RuleID": "r", "Commit": "aaa"},
  {"Description": "new", "StartLine": 1, "File": "new.py", "RuleID": "r", "Commit": "bbb"},
  {"Description": "pending", "StartLine": 1, "File": "nocommit.py", "RuleID": "r"}
]`

func preexistingFiles(res Result) []string {
	var files []string
	for _, f := range res.Findings {
		if f.Preexisting {
			files = append(files, f.File)
		}
	}
	return files
}

func TestRunWithBase_ClassifiesByCommit(t *testing.T) {
	repo := fakeRepo{prCommits: map[string]bool{"bbb": true}}

	res, err := RunWithBase(cfgWith(true, true), bytesFunc(mixedAgeJSON), bytesFunc(trivyJSON), repo, "main")

	require.NoError(t, err)
	assert.Equal(t, []string{"old.py"}, preexistingFiles(res), "no commit and trivy are never preexisting")
	assert.Len(t, res.Findings, 4, "nothing is dropped")
	assert.Contains(t, res.Markdown, "### En este PR")
	assert.Contains(t, res.Markdown, "### Claves que ya estaban en el historial")
	assert.Contains(t, string(res.SARIF), `"preexisting": true`)
	assert.Equal(t, 1, strings.Count(string(res.SARIF), `"preexisting"`))
	assert.Equal(t, 4, res.Counts["CRITICAL"]+res.Counts["HIGH"], "counts keep including everything")
}

func TestRunWithBase_NoBaseClassifiesNothing(t *testing.T) {
	repo := fakeRepo{commitsErr: errors.New("must not be asked")}

	res, err := RunWithBase(cfgWith(true, false), bytesFunc(mixedAgeJSON), mustNotCall(t), repo, "")

	require.NoError(t, err)
	assert.Empty(t, preexistingFiles(res))
	assert.NotContains(t, res.Markdown, "### ")
	assert.NotContains(t, string(res.SARIF), "preexisting")
	assert.Empty(t, res.Warnings)
	same, err := Run(cfgWith(true, false), bytesFunc(mixedAgeJSON), mustNotCall(t), repo)
	require.NoError(t, err)
	assert.Equal(t, same, res)
}

func TestRunWithBase_UnresolvedBaseCountsEverythingAsNewAndSaysSo(t *testing.T) {
	repo := fakeRepo{commitsErr: errors.New("unknown revision")}
	c := cfgWith(true, false)
	c.Enforce, c.FailOn = true, config.FailOnNew

	res, err := RunWithBase(c, bytesFunc(mixedAgeJSON), mustNotCall(t), repo, "main")

	require.NoError(t, err)
	assert.Empty(t, preexistingFiles(res))
	assert.True(t, res.ShouldFail, "everything counts as new")
	assert.Contains(t, res.Markdown, "Revisión incompleta")
	assert.Contains(t, res.Markdown, "no se distingue entre claves nuevas y claves que ya estaban")
	assert.NotContains(t, res.Markdown, "### ")
	require.NotEmpty(t, res.Warnings)
	assert.Contains(t, strings.Join(res.Warnings, "\n"), "unknown revision")
}

func TestRunWithBase_ShallowCloneOnlyGivesTheShallowNotice(t *testing.T) {
	repo := fakeRepo{shallow: true, commitsErr: errors.New("must not be asked")}

	res, err := RunWithBase(cfgWith(true, false), bytesFunc(mixedAgeJSON), mustNotCall(t), repo, "main")

	require.NoError(t, err)
	assert.Empty(t, preexistingFiles(res))
	assert.Contains(t, res.Markdown, "clon superficial")
	assert.NotContains(t, res.Markdown, "no se distingue entre claves")
	assert.Len(t, res.Warnings, 1)
}

func TestRunWithBase_FailOnNew(t *testing.T) {
	c := cfgWith(true, false)
	c.Enforce, c.FailOn = true, config.FailOnNew
	onlyOld := `[{"Description": "old", "StartLine": 1, "File": "old.py", "RuleID": "r", "Commit": "aaa"}]`
	repo := fakeRepo{prCommits: map[string]bool{"bbb": true}}

	res, err := RunWithBase(c, bytesFunc(onlyOld), mustNotCall(t), repo, "main")
	require.NoError(t, err)
	assert.False(t, res.ShouldFail)
	assert.Contains(t, res.Reason, "1 clave(s)")
	assert.Equal(t, 1, res.Counts["CRITICAL"])
	assert.Positive(t, res.Score)

	res, err = RunWithBase(c, bytesFunc(mixedAgeJSON), mustNotCall(t), repo, "main")
	require.NoError(t, err)
	assert.True(t, res.ShouldFail)

	c.FailOn = config.FailOnAll
	res, err = RunWithBase(c, bytesFunc(onlyOld), mustNotCall(t), repo, "main")
	require.NoError(t, err)
	assert.True(t, res.ShouldFail, "fail_on=all is today's behaviour")
}

func TestRunWithBase_FailOnNewWithoutABaseWarns(t *testing.T) {
	c := cfgWith(true, false)
	c.FailOn = config.FailOnNew

	res, err := RunWithBase(c, bytesFunc("[]"), mustNotCall(t), fullRepo, "")

	require.NoError(t, err)
	require.Len(t, res.Warnings, 1)
	assert.Contains(t, res.Warnings[0], "fail_on=new")
}

const acceptedGitleaksJSON = `[
  {"Description": "a", "StartLine": 1, "File": "docs/a.md", "RuleID": "github-pat", "Commit": "c1", "Fingerprint": "c1:docs/a.md:github-pat:1"},
  {"Description": "b", "StartLine": 2, "File": "docs/a.md", "RuleID": "github-pat", "Commit": "c1", "Fingerprint": "c1:docs/a.md:github-pat:2"}
]`

const acceptedTrivyJSON = `{"Results": [{"Target": "go.sum", "Vulnerabilities": [
  {"VulnerabilityID": "CVE-1", "PkgName": "p", "InstalledVersion": "1.0.0", "Severity": "CRITICAL"},
  {"VulnerabilityID": "CVE-2", "PkgName": "p", "InstalledVersion": "1.0.0", "Severity": "LOW"}]}]}`

var acceptedNow = time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)

// acceptedFile loads a file that accepts the given keys until 2027-03-21.
func acceptedFile(t *testing.T, now time.Time, keys ...string) *accept.Set {
	t.Helper()
	path := filepath.Join(t.TempDir(), accept.FileName)
	_, err := accept.Add(path, accept.Entry{ID: "pg-1a2b3c4d", Title: "t", Reason: "falso", Until: "2027-03-21", Keys: keys}, acceptedNow)
	require.NoError(t, err)
	set, err := accept.Load(path, now)
	require.NoError(t, err)
	return set
}

func TestRunWithAccepted_HidesOnlyTheFindingsWhoseKeyIsAccepted(t *testing.T) {
	c := cfgWith(true, true)
	c.Enforce = true
	acc := acceptedFile(t, acceptedNow, "gitleaks:c1:docs/a.md:github-pat:1", "trivy:go.sum:p@1.0.0:CVE-1")

	res, err := RunWithAccepted(c, bytesFunc(acceptedGitleaksJSON), bytesFunc(acceptedTrivyJSON), fullRepo, "", acc)

	require.NoError(t, err)
	require.Len(t, res.Findings, 2, "the second secret and the second CVE are still reported")
	assert.Equal(t, 2, res.Findings[0].Line)
	assert.Equal(t, "CVE-2", res.Findings[1].Rule)
	assert.Equal(t, 1, res.Counts["LOW"])
	assert.Equal(t, 1, res.Counts["CRITICAL"], "only the second secret: the accepted CVE does not count")
	assert.Contains(t, res.Markdown, "> ℹ️ 2 hallazgo(s) aceptado(s) en .pipelineguard-accepted.yml.")
	assert.Contains(t, res.Warnings, "2 hallazgo(s) aceptado(s) en .pipelineguard-accepted.yml.")
	assert.NotContains(t, string(res.SARIF), "CVE-1")
}

func TestRunWithAccepted_EverythingAcceptedIsNotNoFindings(t *testing.T) {
	acc := acceptedFile(t, acceptedNow, "gitleaks:c1:docs/a.md:github-pat:1", "gitleaks:c1:docs/a.md:github-pat:2")

	c := cfgWith(true, false)
	c.Enforce = true
	res, err := RunWithAccepted(c, bytesFunc(acceptedGitleaksJSON), mustNotCall(t), fullRepo, "", acc)

	require.NoError(t, err)
	assert.Empty(t, res.Findings)
	assert.False(t, res.ShouldFail, "accepted findings do not fail the build")
	assert.Contains(t, res.Markdown, "No quedaron hallazgos fuera de lo aceptado en .pipelineguard-accepted.yml.")
	assert.NotContains(t, res.Markdown, "✅")
}

func TestRunWithAccepted_ExpiredAcceptanceIsReportedAndSaid(t *testing.T) {
	acc := acceptedFile(t, time.Date(2027, 3, 22, 0, 0, 0, 0, time.UTC), "gitleaks:c1:docs/a.md:github-pat:1")

	res, err := RunWithAccepted(cfgWith(true, false), bytesFunc(acceptedGitleaksJSON), mustNotCall(t), fullRepo, "", acc)

	require.NoError(t, err)
	assert.Len(t, res.Findings, 2)
	line := "1 aceptación(es) de .pipelineguard-accepted.yml venció(ieron): sus hallazgos vuelven a aparecer."
	assert.Contains(t, res.Warnings, line)
	assert.Contains(t, res.Markdown, line)
	assert.NotContains(t, res.Markdown, "aceptado(s)")
}

func TestRunWithAccepted_PreexistingIsClassifiedAfterAccepting(t *testing.T) {
	acc := acceptedFile(t, acceptedNow, "gitleaks:c1:docs/a.md:github-pat:1")
	repo := fakeRepo{prCommits: map[string]bool{}}

	res, err := RunWithAccepted(cfgWith(true, false), bytesFunc(acceptedGitleaksJSON), mustNotCall(t), repo, "main", acc)

	require.NoError(t, err)
	require.Len(t, res.Findings, 1)
	assert.True(t, res.Findings[0].Preexisting)
}

func TestRunWithBase_WithoutAcceptedFileNothingChanges(t *testing.T) {
	plain, err := RunWithBase(cfgWith(true, true), bytesFunc(acceptedGitleaksJSON), bytesFunc(acceptedTrivyJSON), fullRepo, "")
	require.NoError(t, err)
	withNil, err := RunWithAccepted(cfgWith(true, true), bytesFunc(acceptedGitleaksJSON), bytesFunc(acceptedTrivyJSON), fullRepo, "", nil)
	require.NoError(t, err)
	assert.Equal(t, plain, withNil)
	assert.NotContains(t, plain.Markdown, "aceptad")
	for _, w := range plain.Warnings {
		assert.NotContains(t, w, "aceptad")
	}
}

package check

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"pipelineguard/internal/accept"
	"pipelineguard/internal/config"
)

var today = time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)

// acceptedSet writes an accepted file with one entry per list of keys, valid
// until 2027-03-21, and loads it as of when.
func acceptedSet(t *testing.T, when time.Time, keySets ...[]string) *accept.Set {
	t.Helper()
	path := filepath.Join(t.TempDir(), accept.FileName)
	for i, keys := range keySets {
		id := accept.IDs([][]string{keys})[0]
		_, err := accept.Add(path, accept.Entry{ID: id, Title: "t" + string(rune('a'+i)), Reason: "falso", Until: "2027-03-21", Keys: keys}, today)
		require.NoError(t, err)
	}
	set, err := accept.Load(path, when)
	require.NoError(t, err)
	return set
}

// twoSecrets are two different secrets in the same file with the same rule.
func twoSecrets() Scanners {
	sc := cleanScanners()
	sc.GitleaksHistory = returns(`[
		{"RuleID":"github-pat","File":"docs/a.md","StartLine":1,"Commit":"c1","Fingerprint":"c1:docs/a.md:github-pat:1"},
		{"RuleID":"github-pat","File":"docs/a.md","StartLine":2,"Commit":"c1","Fingerprint":"c1:docs/a.md:github-pat:2"}]`)
	return sc
}

func TestRunWithAccepted_NilAcceptsNothing(t *testing.T) {
	assert.Equal(t, Run(config.DefaultConfig(), goProject, twoSecrets()), RunWithAccepted(config.DefaultConfig(), goProject, twoSecrets(), nil))
}

func TestRunWithAccepted_PartialAcceptanceOfAGroupKeepsTheRest(t *testing.T) {
	acc := acceptedSet(t, today, []string{"gitleaks:c1:docs/a.md:github-pat:1"})

	res := RunWithAccepted(config.DefaultConfig(), goProject, twoSecrets(), acc)

	require.Len(t, res.Blocking, 1, "the item is still there")
	assert.Equal(t, []string{"docs/a.md:2 (commit c1)"}, res.Blocking[0].Where)
	assert.Equal(t, []string{"gitleaks:c1:docs/a.md:github-pat:2"}, res.Blocking[0].Keys)
	assert.Equal(t, 1, res.Accepted)
	assert.Zero(t, res.AcceptedExpired)
	assert.Contains(t, Text(res), "1 hallazgo(s) aceptado(s) en .pipelineguard-accepted.yml.")
	assert.Contains(t, ForAgent(res), "1 hallazgo(s) aceptado(s) en .pipelineguard-accepted.yml.")
	assert.NotContains(t, Text(res), "venció")
}

func TestRunWithAccepted_AcceptingAnItemMakesItsIDStable(t *testing.T) {
	first := Run(config.DefaultConfig(), goProject, twoSecrets())
	require.Len(t, first.Blocking, 1)
	item := first.Blocking[0]
	assert.Regexp(t, `^pg-[0-9a-f]{8}$`, item.ID)
	assert.Equal(t, item.ID, Run(config.DefaultConfig(), goProject, twoSecrets()).Blocking[0].ID)
	assert.Contains(t, Text(first), "\n  1. Token de GitHub [crítico]\n     ID: "+item.ID+"\n     docs/a.md:1")
	assert.Contains(t, ForAgent(first), "### 1. Token de GitHub (CRITICAL)\n\n- ID: "+item.ID+"\n")

	acc := acceptedSet(t, today, item.Keys)
	assert.Equal(t, item.ID, accept.IDs([][]string{item.Keys})[0])
	res := RunWithAccepted(config.DefaultConfig(), goProject, twoSecrets(), acc)
	assert.Empty(t, res.Blocking)
	assert.Equal(t, 2, res.Accepted)
}

func TestRunWithAccepted_AnAreaWithOnlyAcceptedFindingsIsNotClean(t *testing.T) {
	sc := cleanScanners()
	sc.GitleaksHistory = returns(`[{"RuleID":"github-pat","File":"a.md","StartLine":1,"Commit":"c1","Fingerprint":"f1"}]`)
	acc := acceptedSet(t, today, []string{"gitleaks:f1"})

	res := RunWithAccepted(config.DefaultConfig(), goProject, sc, acc)

	assert.Empty(t, res.Blocking)
	assert.Equal(t, 1, res.Accepted)
	assert.Equal(t, []string{areaPending, areaFiles, areaDeps}, res.Clean)
	assert.NotContains(t, Text(res), areaHistory)
	assert.Contains(t, ForAgent(res), "No hay hallazgos que corregir fuera de lo aceptado.")
	assert.NotContains(t, ForAgent(res), "\nNo hay hallazgos que corregir.\n")
	assert.Equal(t, 0, checkExitFor(res), "an accepted secret does not block")
}

func checkExitFor(r Result) int {
	switch {
	case r.Failed():
		return 2
	case len(r.Blocking) > 0:
		return 1
	}
	return 0
}

func TestRunWithAccepted_CountsEveryAreaAndAddsToIgnored(t *testing.T) {
	sc := twoSecrets()
	sc.GitleaksStaged = returns(`[{"RuleID":"github-pat","File":"s.md","StartLine":1,"Fingerprint":"s1"}]`)
	sc.Trivy = returns(`{"Results":[{"Target":"go.mod","Vulnerabilities":[
		{"VulnerabilityID":"CVE-1","PkgName":"p","InstalledVersion":"1.0.0","Severity":"CRITICAL"}]}]}`)
	repo := fakeRepo{tracked: []string{"go.mod", ".env"}}
	acc := acceptedSet(t, today,
		[]string{"gitleaks:s1"}, []string{"trivy:go.mod:p@1.0.0:CVE-1"}, []string{"file:.env"})

	res := RunWithAccepted(config.DefaultConfig(), repo, sc, acc)

	assert.Equal(t, 3, res.Accepted)
	require.Len(t, res.Blocking, 1, "the two secrets of docs/a.md were not accepted")
	assert.NotContains(t, res.Clean, areaPending)
	assert.NotContains(t, res.Clean, areaDeps)
	assert.NotContains(t, res.Clean, areaFiles)
}

func TestRunWithAccepted_ANewCVEOfTheSamePackageIsReported(t *testing.T) {
	sc := cleanScanners()
	sc.Trivy = returns(`{"Results":[{"Target":"go.mod","Vulnerabilities":[
		{"VulnerabilityID":"CVE-1","PkgName":"p","InstalledVersion":"1.0.0","Severity":"HIGH"},
		{"VulnerabilityID":"CVE-2","PkgName":"p","InstalledVersion":"1.0.0","Severity":"HIGH"},
		{"VulnerabilityID":"CVE-1","PkgName":"p","InstalledVersion":"1.1.0","Severity":"HIGH"}]}]}`)
	acc := acceptedSet(t, today, []string{"trivy:go.mod:p@1.0.0:CVE-1"})

	res := RunWithAccepted(config.DefaultConfig(), goProject, sc, acc)

	assert.Equal(t, 1, res.Accepted)
	all := append(res.Blocking, res.Review...)
	require.Len(t, all, 2)
	var text []string
	for _, item := range all {
		text = append(text, item.Title+" "+item.Why)
	}
	joined := strings.Join(text, "\n")
	assert.Contains(t, joined, "p 1.0.0 Tiene 1 vulnerabilidad(es) conocida(s): CVE-2.")
	assert.Contains(t, joined, "p 1.1.0 Tiene 1 vulnerabilidad(es) conocida(s): CVE-1.")
}

func TestRunWithAccepted_SensitiveFilesAreAcceptedOneByOne(t *testing.T) {
	repo := fakeRepo{tracked: []string{"go.mod", ".env", "web/.env"}, untracked: []string{".env.local"}}
	acc := acceptedSet(t, today, []string{"file:.env"})

	res := RunWithAccepted(config.DefaultConfig(), repo, cleanScanners(), acc)

	assert.Equal(t, 1, res.Accepted)
	var where []string
	for _, item := range append(res.Blocking, res.Review...) {
		where = append(where, item.Where...)
	}
	assert.ElementsMatch(t, []string{"web/.env", ".env.local"}, where)
}

func TestRunWithAccepted_BrowserVariableIsAcceptedPerFile(t *testing.T) {
	fs := fakeFS{"src/a.ts": "process.env.VITE_X_SECRET\nprocess.env.VITE_X_SECRET", "src/b.ts": "process.env.VITE_X_SECRET"}
	files := []string{"src/a.ts", "src/b.ts"}
	acc := acceptedSet(t, today, []string{"browser:VITE_X_SECRET:src/a.ts"})

	res := RunWithAccepted(config.DefaultConfig(), fakeRepo{tracked: append([]string{"go.mod"}, files...)}, Scanners{
		GitleaksHistory: returns("[]"), GitleaksStaged: returns("[]"),
		GitleaksWorktree: func(string) ([]byte, error) { return []byte("[]"), nil },
		Trivy:            returns(`{"Results": null}`), ReadFile: fs.read,
	}, acc)

	require.Len(t, res.Blocking, 1)
	assert.Equal(t, []string{"src/b.ts:1"}, res.Blocking[0].Where)
	assert.Equal(t, []string{"browser:VITE_X_SECRET:src/b.ts"}, res.Blocking[0].Keys)
	assert.Equal(t, 1, res.Accepted, "two lines of one file are one finding")
}

func TestRunWithAccepted_ExpiredAcceptanceReportsAgainAndSaysSo(t *testing.T) {
	keys := []string{"gitleaks:c1:docs/a.md:github-pat:1"}

	valid := RunWithAccepted(config.DefaultConfig(), goProject, twoSecrets(), acceptedSet(t, time.Date(2027, 3, 21, 23, 59, 0, 0, time.UTC), keys))
	assert.Equal(t, 1, valid.Accepted, "still valid on its last day")

	res := RunWithAccepted(config.DefaultConfig(), goProject, twoSecrets(), acceptedSet(t, time.Date(2027, 3, 22, 0, 0, 0, 0, time.UTC), keys))

	assert.Zero(t, res.Accepted)
	assert.Equal(t, 1, res.AcceptedExpired)
	require.Len(t, res.Blocking, 1)
	assert.Len(t, res.Blocking[0].Where, 2, "its findings are back")
	for _, out := range []string{Text(res), ForAgent(res)} {
		assert.Contains(t, out, "1 aceptación(es) de .pipelineguard-accepted.yml venció(ieron): sus hallazgos vuelven a aparecer.")
		assert.NotContains(t, out, "hallazgo(s) aceptado(s)")
	}
}

func TestRunWithAccepted_UnrelatedExpiredEntryIsNotMentioned(t *testing.T) {
	acc := acceptedSet(t, time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC), []string{"gitleaks:nothing-like-it"})
	res := RunWithAccepted(config.DefaultConfig(), goProject, twoSecrets(), acc)
	assert.Zero(t, res.AcceptedExpired)
	assert.NotContains(t, Text(res), "venció")
}

func TestRunWithAccepted_AFindingWithoutKeyCannotBeAccepted(t *testing.T) {
	sc := cleanScanners()
	sc.GitleaksHistory = returns(`[{"RuleID":"github-pat","File":"a.md","StartLine":1,"Commit":"c1"}]`)
	res := RunWithAccepted(config.DefaultConfig(), goProject, sc, acceptedSet(t, today, []string{"file:a.md"}))
	require.Len(t, res.Blocking, 1)
	assert.Empty(t, res.Blocking[0].ID)
	assert.Empty(t, res.Blocking[0].Keys)
	assert.NotContains(t, Text(res), "ID:")
	assert.NotContains(t, strings.Join(res.Blocking[0].Fix, "\n"), "accept")
}

func TestRunWithAccepted_GapsCannotBeAccepted(t *testing.T) {
	repo := fakeRepo{tracked: []string{"web/package.json"}}
	res := RunWithAccepted(config.DefaultConfig(), repo, cleanScanners(), acceptedSet(t, today, []string{"file:web/package.json"}))
	require.NotEmpty(t, res.Gaps)
	assert.Zero(t, res.Accepted)
}

func TestForAgent_TellsTheAgentNotToAcceptByItself(t *testing.T) {
	out := ForAgent(Run(config.DefaultConfig(), goProject, cleanScanners()))
	assert.Contains(t, out, "No ejecutes `pipelineguard accept` ni edites `.pipelineguard-accepted.yml` sin preguntar antes")
}

func TestItems_AdviseAcceptInsteadOfGitleaksignore(t *testing.T) {
	res := Run(config.DefaultConfig(), goProject, twoSecrets())
	fix := strings.Join(res.Blocking[0].Fix, "\n")
	assert.Contains(t, fix, "pipelineguard accept "+res.Blocking[0].ID+" --reason", "ready to copy")
	assert.NotContains(t, fix, ".gitleaksignore")
}

func TestRunWithAccepted_IDsOfDifferentItemsDiffer(t *testing.T) {
	sc := cleanScanners()
	sc.GitleaksHistory = returns(`[
		{"RuleID":"github-pat","File":"a.md","StartLine":1,"Commit":"c1","Fingerprint":"f1"},
		{"RuleID":"github-pat","File":"b.md","StartLine":1,"Commit":"c1","Fingerprint":"f2"}]`)
	res := Run(config.DefaultConfig(), goProject, sc)
	require.Len(t, res.Blocking, 2)
	assert.NotEqual(t, res.Blocking[0].ID, res.Blocking[1].ID)
}

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"pipelineguard/internal/accept"
	"pipelineguard/internal/check"
	"pipelineguard/internal/config"
)

var acceptNow = time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)

func secretItem(where ...string) check.Item {
	return check.Item{
		Severity: "CRITICAL", Title: "Token de GitHub", Where: where,
		Keys: []string{"gitleaks:c1:docs/a.md:github-pat:3"}, ID: "pg-1a2b3c4d",
	}
}

func TestRunAccept_FlagErrorsCostNoScanAndWriteNothing(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	for name, opts := range map[string]acceptOptions{
		"no reason":      {id: "pg-1a2b3c4d"},
		"blank reason":   {id: "pg-1a2b3c4d", reason: "   "},
		"multiline":      {id: "pg-1a2b3c4d", reason: "a\nb"},
		"long reason":    {id: "pg-1a2b3c4d", reason: strings.Repeat("a", 201)},
		"past date":      {id: "pg-1a2b3c4d", reason: "ok", until: "2026-12-21"},
		"far date":       {id: "pg-1a2b3c4d", reason: "ok", until: "2028-01-01"},
		"malformed date": {id: "pg-1a2b3c4d", reason: "ok", until: "mañana"},
	} {
		t.Run(name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			assert.Equal(t, 2, runAccept(opts, acceptNow, &stdout, &stderr))
			assert.Empty(t, stdout.String())
			assert.Contains(t, stderr.String(), "pipelineguard: --")
			assert.NoFileExists(t, filepath.Join(dir, accept.FileName))
		})
	}
}

func TestAcceptItem_UnknownIDSuggestsCheck(t *testing.T) {
	path := filepath.Join(t.TempDir(), accept.FileName)
	res := check.Result{Blocking: []check.Item{secretItem("docs/a.md:3 (commit c1)")}}

	for _, id := range []string{"pg-ffffffff", "", "PG-1A2B3C4D", "pg-1a2b3c4\x1b[31m"} {
		_, err := acceptItem(res, id, "falso", "2027-03-21", path, acceptNow)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no hay ningún hallazgo con el ID")
		assert.Contains(t, err.Error(), "pipelineguard check")
		assert.NotContains(t, err.Error(), "\x1b")
	}
	assert.NoFileExists(t, path)
}

func TestAcceptItem_WritesTheEntryAndSaysWhatToDo(t *testing.T) {
	path := filepath.Join(t.TempDir(), accept.FileName)
	res := check.Result{Review: []check.Item{secretItem("docs/a.md:3 (commit c1)", "docs/b.md:1")}}

	out, err := acceptItem(res, "pg-1a2b3c4d", "Es un valor falso del tutorial", "2027-03-21", path, acceptNow)

	require.NoError(t, err)
	assert.Contains(t, out, "Aceptado: Token de GitHub en docs/a.md")
	assert.Contains(t, out, "ID: pg-1a2b3c4d")
	assert.Contains(t, out, "Hasta: 2027-03-21")
	assert.Contains(t, out, ".pipelineguard-accepted.yml")
	assert.Contains(t, out, "git")
	assert.Contains(t, out, "no hace segura una clave real")
	assert.Contains(t, out, "revócala")

	set, err := accept.Load(path, acceptNow)
	require.NoError(t, err)
	require.Len(t, set.Entries(), 1)
	e := set.Entries()[0]
	assert.Equal(t, accept.Entry{ID: "pg-1a2b3c4d", Title: "Token de GitHub en docs/a.md", Reason: "Es un valor falso del tutorial",
		Until: "2027-03-21", Keys: []string{"gitleaks:c1:docs/a.md:github-pat:3"}}, e)
}

func TestAcceptItem_NoRevokeWarningForWhatIsNotASecret(t *testing.T) {
	path := filepath.Join(t.TempDir(), accept.FileName)
	item := check.Item{Title: "Dependencia vulnerable: p 1.0.0", Where: []string{"go.mod"}, Keys: []string{"trivy:go.mod:p@1.0.0:CVE-1"}, ID: "pg-aaaaaaaa"}

	out, err := acceptItem(check.Result{Blocking: []check.Item{item}}, "pg-aaaaaaaa", "no nos afecta", "2027-03-21", path, acceptNow)

	require.NoError(t, err)
	assert.NotContains(t, out, "revócala")
	assert.Contains(t, out, "Aceptado: Dependencia vulnerable: p 1.0.0 en go.mod")
}

func TestAcceptItem_HostileFileNamesRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), accept.FileName)
	hostile := "a \"b\" # c: d\n- id: pg-ffffffff\n\x1b[31m.env"
	item := check.Item{Title: "Archivo sensible dentro de git", Where: []string{hostile}, Keys: []string{accept.FileKey(hostile)}, ID: "pg-1a2b3c4d"}

	_, err := acceptItem(check.Result{Blocking: []check.Item{item}}, "pg-1a2b3c4d", "revisado", "2027-03-21", path, acceptNow)
	require.NoError(t, err)

	set, err := accept.Load(path, acceptNow)
	require.NoError(t, err)
	require.Len(t, set.Entries(), 1)
	assert.NotContains(t, set.Entries()[0].Title, "\n")
	assert.NotContains(t, set.Entries()[0].Title, "\x1b")
	assert.True(t, set.Hide(accept.FileKey(hostile)), "the key keeps the exact name")
}

func TestAcceptItem_RenewsAnExpiredEntry(t *testing.T) {
	path := filepath.Join(t.TempDir(), accept.FileName)
	res := check.Result{Blocking: []check.Item{secretItem("docs/a.md:3")}}
	_, err := acceptItem(res, "pg-1a2b3c4d", "primera", "2027-03-21", path, acceptNow)
	require.NoError(t, err)

	later := time.Date(2027, 3, 22, 9, 0, 0, 0, time.UTC)
	out, err := acceptItem(res, "pg-1a2b3c4d", "segunda", "2027-06-01", path, later)

	require.NoError(t, err)
	assert.Contains(t, out, "Aceptación renovada")
	set, err := accept.Load(path, later)
	require.NoError(t, err)
	require.Len(t, set.Entries(), 1)
	assert.Equal(t, "segunda", set.Entries()[0].Reason)
	assert.Equal(t, "2027-06-01", set.Entries()[0].Until)
}

func TestAcceptItem_RefusesASymlinkedFile(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "elsewhere")
	require.NoError(t, os.WriteFile(target, []byte("x"), 0o644))
	path := filepath.Join(dir, accept.FileName)
	require.NoError(t, os.Symlink(target, path))

	_, err := acceptItem(check.Result{Blocking: []check.Item{secretItem("a:1")}}, "pg-1a2b3c4d", "r", "2027-03-21", path, acceptNow)

	require.Error(t, err)
	raw, _ := os.ReadFile(target)
	assert.Equal(t, "x", string(raw))
}

func TestEntryTitle(t *testing.T) {
	assert.Equal(t, "Token de GitHub en docs/example.md", entryTitle(secretItem("docs/example.md:3 (commit c1)")))
	assert.Equal(t, "Token de GitHub", entryTitle(check.Item{Title: "Token de GitHub"}))
	long := entryTitle(check.Item{Title: "T", Where: []string{strings.Repeat("ñ", 400)}})
	assert.LessOrEqual(t, len([]rune(long)), maxTitleLen)
}

// --- pre-push

const twoLeaks = `[
 {"RuleID":"github-pat","File":"settings.py","StartLine":1,"Commit":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","Fingerprint":"x"},
 {"RuleID":"github-pat","File":"settings.py","StartLine":2,"Commit":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","Fingerprint":"y"}]`

func prePushWithAccepted(t *testing.T, raw string, now time.Time, keys ...string) (int, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), accept.FileName)
	if len(keys) > 0 {
		_, err := accept.Add(path, accept.Entry{ID: "pg-1a2b3c4d", Title: "t", Reason: "r", Until: "2027-03-21", Keys: keys}, acceptNow)
		require.NoError(t, err)
	}
	var stderr bytes.Buffer
	deps := prePushDeps{
		repo:       &fakePushRepo{logOpts: "tip"},
		loadConfig: func(string) (config.Config, error) { return config.DefaultConfig(), nil },
		gitleaks:   func(string) ([]byte, error) { return []byte(raw), nil },
		chdir:      func(string) error { return nil },
		loadAccepted: func(_ string, n time.Time) (*accept.Set, error) {
			return accept.Load(path, n)
		},
		now: func() time.Time { return now },
	}
	return runPrePush("origin", strings.NewReader(pushLine), deps, &stderr), stderr.String()
}

func TestPrePush_AcceptedSecretLetsThePushThroughAndSaysSo(t *testing.T) {
	code, out := prePushWithAccepted(t, oneLeak, acceptNow, "gitleaks:x")
	assert.Equal(t, 0, code)
	assert.Contains(t, out, "1 hallazgo(s) aceptado(s) en .pipelineguard-accepted.yml.")
	assert.NotContains(t, out, "detuvo")
}

func TestPrePush_OnlyTheAcceptedSecretIsHidden(t *testing.T) {
	code, out := prePushWithAccepted(t, twoLeaks, acceptNow, "gitleaks:x")
	assert.Equal(t, 1, code)
	assert.Contains(t, out, "1 hallazgo(s) aceptado(s)")
	assert.Contains(t, out, "hay 1 clave(s) nueva(s)")
	assert.Contains(t, out, "settings.py:2")
	assert.NotContains(t, out, "settings.py:1")
}

func TestPrePush_ExpiredAcceptanceStopsThePushAndSaysSo(t *testing.T) {
	code, out := prePushWithAccepted(t, oneLeak, time.Date(2027, 3, 22, 0, 0, 0, 0, time.UTC), "gitleaks:x")
	assert.Equal(t, 1, code)
	assert.Contains(t, out, "1 aceptación(es) de .pipelineguard-accepted.yml venció(ieron)")
	assert.NotContains(t, out, "hallazgo(s) aceptado(s)")
}

func TestPrePush_WithoutAcceptedFileSaysNothingAboutIt(t *testing.T) {
	_, out := prePushWithAccepted(t, oneLeak, acceptNow)
	assert.NotContains(t, out, "acept")
}

func TestPrePush_BrokenAcceptedFileStopsThePush(t *testing.T) {
	var stderr bytes.Buffer
	deps := prePushDeps{
		repo:         &fakePushRepo{logOpts: "tip"},
		loadConfig:   func(string) (config.Config, error) { return config.DefaultConfig(), nil },
		gitleaks:     neverScan(t),
		chdir:        func(string) error { return nil },
		loadAccepted: func(string, time.Time) (*accept.Set, error) { return nil, assert.AnError },
	}
	assert.Equal(t, 2, runPrePush("origin", strings.NewReader(pushLine), deps, &stderr))
	assert.Contains(t, stderr.String(), "no se revisó nada")
	assert.Contains(t, stderr.String(), "git push --no-verify")
}

func TestRealOrchestrator_BrokenAcceptedFileIsAnErrorBeforeAnyScan(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, accept.FileName), []byte("accepted:\n  - id: nope\n"), 0o644))
	t.Chdir(dir)

	_, err := realOrchestrator(config.DefaultConfig())

	require.Error(t, err)
	assert.Contains(t, err.Error(), "entrada 1")
	assert.Equal(t, 2, exitCode(err, false))
}

func TestRunCheck_BrokenAcceptedFileIsExit2WithoutAReport(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("GIT_CEILING_DIRECTORIES", filepath.Dir(dir))
	require.NoError(t, os.WriteFile(filepath.Join(dir, accept.FileName), []byte("nonsense: 1\n"), 0o644))
	t.Chdir(dir)

	var stdout, stderr bytes.Buffer
	code := runCheck(checkOptions{configPath: defaultConfigPath, offline: true}, &stdout, &stderr)

	assert.Equal(t, 2, code)
	assert.Empty(t, stdout.String())
	assert.Contains(t, stderr.String(), "campo desconocido")
}

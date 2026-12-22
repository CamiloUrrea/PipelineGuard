//go:build integration

// Integration tests of `pipelineguard accept`: real git and gitleaks. A fake
// secret is accepted and then `check`, the root command and the pre-push hook
// must stop reporting it, and say so.
package main

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"pipelineguard/internal/accept"
)

var idPattern = regexp.MustCompile(`ID: (pg-[0-9a-f]+)`)

const acceptedLine = "aceptado(s) en .pipelineguard-accepted.yml."

// secretRepo returns a repository with the hook installed and a committed fake
// token in settings.py. trivy is off: it needs the network.
func secretRepo(t *testing.T) (work, remote, token string) {
	t.Helper()
	work, remote = hookRepo(t)
	token = fakeToken(t)
	write(t, work, ".pipelineguard.yml", "enforce: true\nscanners: {gitleaks: true, trivy: false}\n")
	commitFile(t, work, "settings.py", "token = \""+token+"\"\n")
	return work, remote, token
}

func acceptIn(t *testing.T, dir, id string) (code int, stdout, stderr string) {
	t.Helper()
	t.Chdir(dir)
	var out, errOut bytes.Buffer
	code = runAccept(acceptOptions{id: id, reason: "Es un valor falso del tutorial", configPath: defaultConfigPath, offline: true},
		time.Now(), &out, &errOut)
	return code, out.String(), errOut.String()
}

// firstID runs check and returns the ID it shows for the only blocking item.
func firstID(t *testing.T, dir string) string {
	t.Helper()
	code, report := runCheckIn(t, dir, checkOptions{offline: true})
	require.Equal(t, 1, code, report)
	m := idPattern.FindStringSubmatch(report)
	require.NotNil(t, m, report)
	return m[1]
}

func TestIntegration_AcceptedSecretStopsBeingReportedEverywhere(t *testing.T) {
	work, remote, token := secretRepo(t)
	id := firstID(t, work)

	code, stdout, stderr := acceptIn(t, work, id)
	require.Equal(t, 0, code, stdout+stderr)
	assert.Contains(t, stdout, "Aceptado: Token de GitHub en settings.py")
	assert.Contains(t, stdout, "revócala")
	assert.Contains(t, stdout, "git")

	file, err := os.ReadFile(filepath.Join(work, accept.FileName))
	require.NoError(t, err)
	assert.Contains(t, string(file), "id: "+id)
	assert.Contains(t, string(file), "Es un valor falso del tutorial")
	assert.NotContains(t, string(file), token)
	assert.NotContains(t, stdout+stderr, token)

	// check
	code, report := runCheckIn(t, work, checkOptions{offline: true})
	assert.Equal(t, 0, code, report)
	assert.Contains(t, report, "1 hallazgo(s) "+acceptedLine)
	assert.NotContains(t, report, "Claves en el historial de git")
	assert.NotContains(t, report, "BLOQUEA")
	assert.NotContains(t, report, token)

	agent := func() string {
		t.Chdir(work)
		var out, errOut bytes.Buffer
		runCheck(checkOptions{offline: true, forAgent: true, configPath: defaultConfigPath}, &out, &errOut)
		return out.String()
	}()
	assert.Contains(t, agent, "No hay hallazgos que corregir fuera de lo aceptado.")

	// the root command
	res := scan(t, work, "enforce: true\nscanners: {gitleaks: true, trivy: false}\n")
	assert.Equal(t, 0, res.code, res.stderr)
	assert.Contains(t, res.stdout, "1 hallazgo(s) "+acceptedLine)
	assert.Contains(t, res.stdout, "No quedaron hallazgos fuera de lo aceptado")
	assert.NotContains(t, res.stdout, "✅")
	assert.Contains(t, res.stderr, "1 hallazgo(s) "+acceptedLine)
	assert.NotContains(t, res.stdout+res.stderr+res.sarif, token)

	// the pre-push hook
	out, pushCode := gitCode(t, work, "push", "origin", "main")
	assert.Equal(t, 0, pushCode, out)
	assert.Contains(t, out, "1 hallazgo(s) "+acceptedLine)
	assert.True(t, remoteHas(t, remote, "refs/heads/main"))
	assert.NotContains(t, out, token)
}

func TestIntegration_ASecondSecretInTheSameFileIsStillReported(t *testing.T) {
	work, _, token := secretRepo(t)
	code, _, stderr := acceptIn(t, work, firstID(t, work))
	require.Equal(t, 0, code, stderr)

	second := fakeToken(t)
	commitFile(t, work, "settings.py", "token = \""+token+"\"\nother = \""+second+"\"\n")

	code, report := runCheckIn(t, work, checkOptions{offline: true})
	assert.Equal(t, 1, code, report)
	assert.Contains(t, report, "settings.py:2")
	assert.NotContains(t, report, "settings.py:1 ")
	assert.Contains(t, report, "1 hallazgo(s) "+acceptedLine)
	assert.NotContains(t, report, second)
	assert.Regexp(t, `ID: pg-[0-9a-f]{8}`, report)

	res := scan(t, work, "enforce: true\nscanners: {gitleaks: true, trivy: false}\n")
	assert.Equal(t, 1, res.code, res.stderr)
	assert.Contains(t, res.stdout, "settings.py:2")
	assert.NotContains(t, res.stdout, "settings.py:1 ")
	assert.Contains(t, res.stdout, "1 hallazgo(s) "+acceptedLine)

	out, pushCode := gitCode(t, work, "push", "origin", "main")
	assert.NotEqual(t, 0, pushCode, out)
	assert.Contains(t, out, "settings.py:2")
	assert.NotContains(t, out, token+"\n")
	assert.NotContains(t, out, second)
}

func TestIntegration_AnExpiredAcceptanceComesBack(t *testing.T) {
	work, _, token := secretRepo(t)
	id := firstID(t, work)
	code, _, stderr := acceptIn(t, work, id)
	require.Equal(t, 0, code, stderr)

	// Age the entry: only a hand-edited file can hold a past date.
	path := filepath.Join(work, accept.FileName)
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	aged := regexp.MustCompile(`until: \S+`).ReplaceAllString(string(raw), "until: 2020-01-01")
	require.NoError(t, os.WriteFile(path, []byte(aged), 0o644))

	code, report := runCheckIn(t, work, checkOptions{offline: true})
	assert.Equal(t, 1, code, report)
	assert.Contains(t, report, "settings.py:1")
	assert.Contains(t, report, "1 aceptación(es) de .pipelineguard-accepted.yml venció(ieron)")
	assert.NotContains(t, report, acceptedLine)
	assert.Contains(t, report, "ID: "+id, "the same finding has the same ID")

	res := scan(t, work, "enforce: true\nscanners: {gitleaks: true, trivy: false}\n")
	assert.Equal(t, 1, res.code, res.stderr)
	assert.Contains(t, res.stdout, "venció(ieron)")

	out, pushCode := gitCode(t, work, "push", "origin", "main")
	assert.NotEqual(t, 0, pushCode, out)
	assert.Contains(t, out, "venció(ieron)")

	// Accepting it again renews the same entry.
	code, stdout, stderr := acceptIn(t, work, id)
	require.Equal(t, 0, code, stdout+stderr)
	assert.Contains(t, stdout, "Aceptación renovada")
	renewed, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, 1, strings.Count(string(renewed), "- id: "), "updated, not duplicated")
	assert.NotContains(t, string(renewed), "2020-01-01")
	assert.NotContains(t, string(renewed), token)
	code, report = runCheckIn(t, work, checkOptions{offline: true})
	assert.Equal(t, 0, code, report)
}

func TestIntegration_AcceptWithAnUnknownIDChangesNothing(t *testing.T) {
	work, _, _ := secretRepo(t)

	code, stdout, stderr := acceptIn(t, work, "pg-ffffffff")

	assert.Equal(t, 2, code)
	assert.Empty(t, stdout)
	assert.Contains(t, stderr, "pipelineguard check")
	assert.NoFileExists(t, filepath.Join(work, accept.FileName))
}

func TestIntegration_ABrokenAcceptedFileIsAFailureEverywhere(t *testing.T) {
	work, remote, token := secretRepo(t)
	write(t, work, accept.FileName, "accepted:\n  - id: pg-1a2b3c4d\n    title: \"t\"\n    reason: \"\"\n    until: 2027-03-21\n    keys: [\"file:x\"]\n")

	code, report := runCheckIn(t, work, checkOptions{offline: true})
	assert.Equal(t, 2, code)
	assert.Empty(t, report, "nothing is reported as if it were clean")

	res := scan(t, work, "enforce: true\nscanners: {gitleaks: true, trivy: false}\n")
	assert.Equal(t, 2, res.code)
	assert.Contains(t, res.stderr, "entrada 1 (pg-1a2b3c4d)")
	assert.Empty(t, res.stdout)

	out, pushCode := gitCode(t, work, "push", "origin", "main")
	assert.NotEqual(t, 0, pushCode, out)
	assert.Contains(t, out, "no se revisó nada")
	assert.False(t, remoteHas(t, remote, "refs/heads/main"))

	code, stdout, stderr := acceptIn(t, work, "pg-ffffffff")
	assert.Equal(t, 2, code, stdout)
	assert.Contains(t, stderr, "entrada 1")
	assert.NotContains(t, out+stderr, token)
}

func TestIntegration_AcceptedFileIsFoundAtTheRootFromASubfolder(t *testing.T) {
	work, _, _ := secretRepo(t)
	id := firstID(t, work)
	require.NoError(t, os.MkdirAll(filepath.Join(work, "sub"), 0o755))

	code, _, stderr := acceptIn(t, filepath.Join(work, "sub"), id)

	require.Equal(t, 0, code, stderr)
	assert.FileExists(t, filepath.Join(work, accept.FileName))
	assert.NoFileExists(t, filepath.Join(work, "sub", accept.FileName))
}

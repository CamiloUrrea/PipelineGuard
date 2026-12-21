//go:build integration

// Integration tests: the whole flow with the real gitleaks and trivy binaries,
// on throwaway repositories. They need both scanners on PATH, and trivy
// downloads its vulnerability database, so they are not part of `go test ./...`:
//
//	go test -tags integration ./cmd/pipelineguard/
package main

import (
	"bytes"
	"crypto/rand"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"pipelineguard/internal/config"
)

// fakeToken returns a random string with the shape of a GitHub token. It is
// generated on every run so that no token-like literal is ever committed.
func fakeToken(t *testing.T) string {
	t.Helper()
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	var b strings.Builder
	b.WriteString("ghp_")
	for range 36 {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		require.NoError(t, err)
		b.WriteByte(alphabet[n.Int64()])
	}
	return b.String()
}

func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	base := []string{"-c", "user.name=test", "-c", "user.email=test@example.invalid",
		"-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main"}
	cmd := exec.Command("git", append(base, args...)...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	require.NoErrorf(t, err, "git %v: %s", args, out)
}

func commitFile(t *testing.T, dir, name, content string) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644))
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "-m", "change "+name)
}

type output struct {
	code                  int
	stdout, stderr, sarif string
}

// scan runs the real flow in dir with the given .pipelineguard.yml.
func scan(t *testing.T, dir, configYAML string) output {
	t.Helper()
	cfgPath := filepath.Join(t.TempDir(), "config.yml")
	require.NoError(t, os.WriteFile(cfgPath, []byte(configYAML), 0o644))
	t.Chdir(dir)

	var sarif []byte
	var stdout, stderr bytes.Buffer
	code := runApp(cfgPath, "results.sarif", config.Load, realOrchestrator,
		func(_ string, data []byte) error { sarif = data; return nil }, &stdout, &stderr)
	return output{code: code, stdout: stdout.String(), stderr: stderr.String(), sarif: string(sarif)}
}

const onlyGitleaks = "enforce: true\nscanners: {gitleaks: true, trivy: false}\n"

// repoWithDeletedToken returns a repository where a token was committed and then
// removed in a later commit.
func repoWithDeletedToken(t *testing.T) (dir, token string) {
	t.Helper()
	dir, token = t.TempDir(), fakeToken(t)
	git(t, dir, "init", "-q")
	commitFile(t, dir, "settings.py", "token = \""+token+"\"\n")
	commitFile(t, dir, "settings.py", "token = None\n")
	return dir, token
}

func TestIntegration_DeletedTokenInFullHistory(t *testing.T) {
	dir, token := repoWithDeletedToken(t)

	res := scan(t, dir, onlyGitleaks)

	assert.Equal(t, 1, res.code, res.stderr)
	assert.Contains(t, res.stdout, "settings.py:1")
	assert.Contains(t, res.stdout, "sigue en el historial")
	assert.NotContains(t, res.stdout, "Revisión incompleta")
	assert.NotContains(t, res.sarif, "startLine")
	assert.NotContains(t, res.stdout+res.stderr+res.sarif, token)
}

// The bug this suite exists for: actions/checkout clones with depth 1 by
// default, and the report used to say that everything was fine.
func TestIntegration_DeletedTokenInShallowCloneIsNotReportedAsClean(t *testing.T) {
	src, _ := repoWithDeletedToken(t)
	clone := filepath.Join(t.TempDir(), "clone")
	git(t, src, "clone", "-q", "--depth", "1", "file://"+filepath.ToSlash(src), clone)

	res := scan(t, clone, onlyGitleaks)

	assert.Equal(t, 0, res.code, res.stderr)
	assert.Contains(t, res.stdout, "Revisión incompleta")
	assert.NotContains(t, res.stdout, "✅")
	assert.Contains(t, res.stderr, "fetch-depth: 0")
}

func TestIntegration_CurrentTokenKeepsItsLine(t *testing.T) {
	dir, token := t.TempDir(), fakeToken(t)
	git(t, dir, "init", "-q")
	commitFile(t, dir, "settings.py", "token = \""+token+"\"\n")
	commitFile(t, dir, "settings.py", "# added above\ntoken = \""+token+"\"\n")

	res := scan(t, dir, onlyGitleaks)

	assert.Equal(t, 1, res.code, res.stderr)
	assert.Contains(t, res.stdout, "settings.py:2")
	assert.Contains(t, res.sarif, `"startLine": 2`)
	assert.NotContains(t, res.stdout+res.stderr+res.sarif, token)
}

func TestIntegration_OutsideARepositoryIsAToolFailure(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("GIT_CEILING_DIRECTORIES", filepath.Dir(dir))

	res := scan(t, dir, onlyGitleaks)

	assert.Equal(t, 2, res.code, "git failing must never look like 0 findings")
	assert.Empty(t, res.stdout)
}

func TestIntegration_TrivyFindsAVulnerableDependency(t *testing.T) {
	dir := t.TempDir()
	lock := `{"name": "demo", "version": "1.0.0", "lockfileVersion": 3, "packages": {
	  "": {"name": "demo", "version": "1.0.0", "dependencies": {"lodash": "4.17.15"}},
	  "node_modules/lodash": {"version": "4.17.15"}
	}}`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(lock), 0o644))

	res := scan(t, dir, "enforce: false\nscanners: {gitleaks: false, trivy: true}\n")

	assert.Equal(t, 0, res.code, res.stderr)
	assert.Contains(t, res.stdout, "CVE-2021-23337")
}

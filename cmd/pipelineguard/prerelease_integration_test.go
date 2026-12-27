//go:build integration

// Integration tests of the silent misses found before the first release: they
// run the real git and gitleaks against configurations that used to make
// gitleaks report nothing.
package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// userGitConfig makes content the user's global git configuration.
func userGitConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "gitconfig")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
	t.Setenv("GIT_CONFIG_GLOBAL", path)
	t.Setenv("GIT_CONFIG_SYSTEM", os.DevNull)
	return path
}

const checkGitleaksOnly = "scanners: {trivy: false}\n"

func TestIntegration_ColouredGitOutputDoesNotHideSecrets(t *testing.T) {
	userGitConfig(t, "[color]\n\tui = always\n\tdiff = always\n")
	dir, committed, staged := t.TempDir(), fakeToken(t), fakeToken(t)
	git(t, dir, "init", "-q")
	commitFile(t, dir, "settings.py", "token = \""+committed+"\"\n")
	write(t, dir, ".pipelineguard.yml", checkGitleaksOnly)
	write(t, dir, "staged.py", "token = \""+staged+"\"\n")
	git(t, dir, "add", "staged.py")

	res := scan(t, dir, onlyGitleaks)
	assert.Equal(t, 1, res.code, res.stderr)
	assert.Contains(t, res.stdout, "settings.py:1")

	code, out := runCheckIn(t, dir, checkOptions{})
	assert.Equal(t, 1, code, out)
	assert.Contains(t, out, "settings.py:1")
	assert.Contains(t, out, "staged.py:1 (sin commit)")
	assert.NotContains(t, out+res.stdout+res.stderr, committed)
	assert.NotContains(t, out, staged)
}

func TestIntegration_GitLogConfigDoesNotHideTheFirstCommit(t *testing.T) {
	// showRoot = false hides the diff of the first commit; showSignature = true
	// makes git write to stderr for signed or badly configured repositories.
	userGitConfig(t, "[log]\n\tshowRoot = false\n\tshowSignature = true\n")
	dir := t.TempDir()
	git(t, dir, "init", "-q")
	commitFile(t, dir, "first.py", "token = \""+fakeToken(t)+"\"\n")
	write(t, dir, ".pipelineguard.yml", checkGitleaksOnly)

	res := scan(t, dir, onlyGitleaks)
	assert.Equal(t, 1, res.code, res.stderr)
	assert.Contains(t, res.stdout, "first.py:1")

	code, out := runCheckIn(t, dir, checkOptions{})
	assert.Equal(t, 1, code, out)
	assert.Contains(t, out, "first.py:1")
}

func TestIntegration_GitattributesCannotHideSecrets(t *testing.T) {
	userGitConfig(t, "")
	dir := t.TempDir()
	git(t, dir, "init", "-q")
	// Each way of telling git not to show a file's content.
	write(t, dir, ".gitattributes", "nodiff.py -diff\nbin.py binary\ntext.py diff=hide\n")
	git(t, dir, "config", "diff.hide.textconv", "echo nothing #")
	write(t, dir, ".pipelineguard.yml", checkGitleaksOnly)
	tokens := map[string]string{}
	for _, name := range []string{"nodiff.py", "bin.py", "text.py"} {
		tokens[name] = fakeToken(t)
		write(t, dir, name, "token = \""+tokens[name]+"\"\n")
	}
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "-m", "attributes")
	pending := fakeToken(t)
	write(t, dir, "pending.py", "token = \""+pending+"\"\n")
	write(t, dir, ".gitattributes", "*.py -diff\n")

	res := scan(t, dir, onlyGitleaks)
	assert.Equal(t, 1, res.code, res.stderr)
	code, out := runCheckIn(t, dir, checkOptions{})
	assert.Equal(t, 1, code, out)
	for name := range tokens {
		assert.Contains(t, res.stdout, name+":1")
		assert.Contains(t, out, name+":1")
	}
	assert.Contains(t, out, "pending.py:1 (sin commit)")
}

func TestIntegration_GlobalGitattributesCannotHideSecrets(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the global attributes file is only neutralised outside Windows")
	}
	attrs := filepath.Join(t.TempDir(), "attributes")
	require.NoError(t, os.WriteFile(attrs, []byte("*.py -diff\n"), 0o644))
	userGitConfig(t, "[core]\n\tattributesFile = "+filepath.ToSlash(attrs)+"\n")
	dir := t.TempDir()
	git(t, dir, "init", "-q")
	commitFile(t, dir, "a.py", "token = \""+fakeToken(t)+"\"\n")

	res := scan(t, dir, onlyGitleaks)

	assert.Equal(t, 1, res.code, res.stderr)
	assert.Contains(t, res.stdout, "a.py:1")
}

func TestIntegration_GitleaksConfigWithoutRulesIsNeverNothingFound(t *testing.T) {
	userGitConfig(t, "")
	dir, token := t.TempDir(), fakeToken(t)
	git(t, dir, "init", "-q")
	write(t, dir, ".gitleaks.toml", "[allowlist]\npaths = ['''docs/''']\n")
	write(t, dir, ".pipelineguard.yml", checkGitleaksOnly)
	commitFile(t, dir, "a.py", "token = \""+token+"\"\n")

	code, out := runCheckIn(t, dir, checkOptions{})

	assert.Equal(t, 2, code, out)
	assert.Contains(t, out, "NO SE PUDO REVISAR")
	assert.Contains(t, out, "useDefault = true")
	assert.NotContains(t, out, "Claves en el historial de git\n", "not listed as reviewed")

	// With the fix the file suggests, the secret is found again.
	write(t, dir, ".gitleaks.toml", "[extend]\nuseDefault = true\n\n[allowlist]\npaths = ['''docs/''']\n")
	code, out = runCheckIn(t, dir, checkOptions{})
	assert.Equal(t, 1, code, out)
	assert.Contains(t, out, "a.py:1")
	assert.NotContains(t, out, token)
}

func TestIntegration_HookStopsThePushWhenGitleaksConfigHasNoRules(t *testing.T) {
	work, remote := hookRepo(t)
	write(t, work, ".gitleaks.toml", "[allowlist]\npaths = ['''docs/''']\n")
	commitFile(t, work, "a.py", "token = \""+fakeToken(t)+"\"\n")

	out, code := gitCode(t, work, "push", "origin", "main")

	assert.NotEqual(t, 0, code, out)
	assert.Contains(t, out, "useDefault = true")
	assert.False(t, remoteHas(t, remote, "refs/heads/main"))
}

func TestIntegration_CheckNamesSubmodules(t *testing.T) {
	userGitConfig(t, "")
	dir := t.TempDir()
	git(t, dir, "init", "-q")
	write(t, dir, ".pipelineguard.yml", "scanners: {gitleaks: false, trivy: false}\n")
	commitFile(t, dir, "a.txt", "x\n")
	// A gitlink is enough: git stores only the commit id.
	git(t, dir, "update-index", "--add", "--cacheinfo", "160000,"+"4b825dc642cb6eb9a060e54bf8d69288fbee4904"+",vendor/lib")

	code, out := runCheckIn(t, dir, checkOptions{})

	assert.Equal(t, 0, code, "a known limit is not a failure: %s", out)
	assert.Contains(t, out, "vendor/lib")
	assert.Contains(t, out, "dentro de cada uno")
}

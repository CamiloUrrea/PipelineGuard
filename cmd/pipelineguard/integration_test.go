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
	require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755))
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

// runCheckIn runs `pipelineguard check` in dir and returns its report.
func runCheckIn(t *testing.T, dir string, opts checkOptions) (code int, report string) {
	t.Helper()
	t.Chdir(dir)
	opts.configPath = defaultConfigPath
	var stdout, stderr bytes.Buffer
	code = runCheck(opts, &stdout, &stderr)
	return code, stdout.String()
}

func write(t *testing.T, dir, name, content string) {
	t.Helper()
	path := filepath.Join(dir, name)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
}

func TestIntegration_CheckFindsSecretsWhereverTheyAre(t *testing.T) {
	dir, deleted := repoWithDeletedToken(t)
	write(t, dir, ".pipelineguard.yml", "scanners: {trivy: false}\n")
	write(t, dir, ".gitignore", ".env\n")
	write(t, dir, "modified.py", "x = 1\n")
	// git warns on stderr about these line endings, which used to stop gitleaks.
	write(t, dir, "crlf.txt", "a\r\n")
	git(t, dir, "config", "core.autocrlf", "input")
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "-m", "base")

	staged, modified, untracked, ignored := fakeToken(t), fakeToken(t), fakeToken(t), fakeToken(t)
	write(t, dir, "staged.py", "token = \""+staged+"\"\n")
	git(t, dir, "add", "staged.py")
	write(t, dir, "crlf.txt", "a\r\nb\r\n")
	write(t, dir, "modified.py", "token = \""+modified+"\"\n")
	write(t, dir, "sub/untracked.py", "token = \""+untracked+"\"\n")
	write(t, dir, ".env", "TOKEN="+ignored+"\n")

	for _, forAgent := range []bool{false, true} {
		// From a subfolder: the whole project must still be reviewed.
		code, out := runCheckIn(t, filepath.Join(dir, "sub"), checkOptions{forAgent: forAgent})
		assert.Equal(t, 1, code, out)
		assert.Contains(t, out, "settings.py:1 (commit")
		assert.Contains(t, out, "staged.py:1 (sin commit)")
		assert.Contains(t, out, "modified.py:1 (sin commit)")
		assert.Contains(t, out, "sub/untracked.py:1 (sin commit)")
		assert.NotContains(t, out, ".env:1", "an ignored .env is where secrets belong")
		for _, token := range []string{deleted, staged, modified, untracked, ignored} {
			assert.NotContains(t, out, token)
		}
	}
}

func TestIntegration_CheckCleanProject(t *testing.T) {
	dir := t.TempDir()
	git(t, dir, "init", "-q")
	write(t, dir, ".gitignore", ".env\n")
	write(t, dir, ".env", "PASSWORD=x\n")
	commitFile(t, dir, "go.mod", "module demo\n\ngo 1.26\n")

	code, out := runCheckIn(t, dir, checkOptions{})
	assert.Equal(t, 0, code, out)
	assert.NotContains(t, out, "NO SE PUDO REVISAR")
}

func TestIntegration_CheckOutsideARepository(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("GIT_CEILING_DIRECTORIES", filepath.Dir(dir))

	code, out := runCheckIn(t, dir, checkOptions{})
	assert.Equal(t, 2, code)
	assert.Contains(t, out, "git init")
	assert.NotContains(t, out, "SIN PROBLEMAS", "nothing could be fully reviewed")
}

func TestIntegration_IgnorePathsHidesASecretAndSaysSo(t *testing.T) {
	dir, token := t.TempDir(), fakeToken(t)
	git(t, dir, "init", "-q")
	commitFile(t, dir, "testdata/leak.py", "token = \""+token+"\"\n")

	// Without the option the secret blocks, so the cases below prove the effect.
	res := scan(t, dir, onlyGitleaks)
	require.Equal(t, 1, res.code, res.stderr)
	assert.Contains(t, res.stdout, "testdata/leak.py:1")

	res = scan(t, dir, onlyGitleaks+"ignore_paths: [\"testdata/\"]\n")
	assert.Equal(t, 0, res.code, res.stderr)
	assert.Contains(t, res.stdout, "Se ignoraron 1 hallazgo(s) por ignore_paths.")
	assert.NotContains(t, res.stdout, "✅", "everything was ignored: that is not 'no findings'")
	assert.NotContains(t, res.stdout, "leak.py")
	assert.NotContains(t, res.sarif, "leak.py")
	assert.Contains(t, res.stderr, "ignore_paths")
	assert.NotContains(t, res.stdout+res.stderr+res.sarif, token)

	// The same file, through `check`.
	write(t, dir, ".pipelineguard.yml", "scanners: {trivy: false}\nignore_paths: [\"testdata/\"]\n")
	for _, forAgent := range []bool{false, true} {
		code, out := runCheckIn(t, dir, checkOptions{forAgent: forAgent})
		assert.Equal(t, 0, code, out)
		assert.Contains(t, out, "Se ignoraron 1 hallazgo(s) por ignore_paths")
		assert.NotContains(t, out, "leak.py")
		assert.NotContains(t, out, "Claves en el historial de git\n", "an area that only had ignored findings is not clean")
		assert.NotContains(t, out, token)
	}
}

func TestIntegration_CheckFindsAPrivateKeyExposedToTheBrowser(t *testing.T) {
	dir, value := t.TempDir(), "sk-"+strings.TrimPrefix(fakeToken(t), "ghp_")
	git(t, dir, "init", "-q")
	write(t, dir, ".pipelineguard.yml", "scanners: {gitleaks: false, trivy: false}\n")
	write(t, dir, ".gitignore", ".env\n")
	write(t, dir, ".env", "NEXT_PUBLIC_OPENAI_API_KEY="+value+"\n")
	commitFile(t, dir, "src/a.ts", "const key = process.env.NEXT_PUBLIC_OPENAI_API_KEY\n")

	for _, forAgent := range []bool{false, true} {
		code, out := runCheckIn(t, dir, checkOptions{forAgent: forAgent})
		assert.Equal(t, 1, code, out)
		assert.Contains(t, out, "NEXT_PUBLIC_OPENAI_API_KEY")
		assert.Contains(t, out, "src/a.ts:1")
		assert.NotContains(t, out, ".env:1", "an ignored .env is not read")
		assert.NotContains(t, out, value)
	}

	// A public-by-design name is silent.
	commitFile(t, dir, "src/a.ts", "const key = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY\n")
	code, out := runCheckIn(t, dir, checkOptions{})
	assert.Equal(t, 0, code, out)
	assert.Contains(t, out, "Claves privadas en variables públicas del navegador")
	assert.NotContains(t, out, value)
}

func TestIntegration_InvalidIgnorePathsIsAToolFailure(t *testing.T) {
	dir := t.TempDir()
	git(t, dir, "init", "-q")
	commitFile(t, dir, "a.txt", "x\n")

	res := scan(t, dir, onlyGitleaks+"ignore_paths: [\"!a.txt\"]\n")

	assert.Equal(t, 2, res.code)
	assert.Contains(t, res.stderr, "!a.txt")
	assert.Empty(t, res.stdout)
}

// prClone returns a full clone, checked out on a branch "pr" that is one commit
// ahead of main. main holds an old secret that was committed and then deleted.
// With withNew the PR commit adds a second secret.
func prClone(t *testing.T, withNew bool) (clone, oldToken, newToken string) {
	t.Helper()
	src, oldToken := repoWithDeletedToken(t)
	clone = filepath.Join(t.TempDir(), "clone")
	git(t, src, "clone", "-q", "file://"+filepath.ToSlash(src), clone)
	git(t, clone, "checkout", "-q", "-b", "pr")
	newToken = fakeToken(t)
	if withNew {
		commitFile(t, clone, "feature.py", "token = \""+newToken+"\"\n")
	} else {
		commitFile(t, clone, "feature.py", "x = 1\n")
	}
	return clone, oldToken, newToken
}

func TestIntegration_PullRequestSeparatesNewSecretsFromOldOnes(t *testing.T) {
	clone, oldToken, newToken := prClone(t, true)
	t.Setenv("GITHUB_BASE_REF", "main")

	for _, failOn := range []string{"all", "new"} {
		res := scan(t, clone, onlyGitleaks+"fail_on: "+failOn+"\n")

		assert.Equal(t, 1, res.code, "fail_on=%s: %s", failOn, res.stderr)
		iNew := strings.Index(res.stdout, "### En este PR")
		iOld := strings.Index(res.stdout, "### Claves que ya estaban en el historial")
		require.True(t, iNew >= 0 && iOld > iNew, res.stdout)
		assert.Contains(t, res.stdout[iNew:iOld], "feature.py:1")
		assert.NotContains(t, res.stdout[iNew:iOld], "settings.py")
		assert.Contains(t, res.stdout[iOld:], "settings.py:1")
		assert.NotContains(t, res.stdout[iOld:], "feature.py")
		assert.Contains(t, res.sarif, `"preexisting": true`)
		assert.Equal(t, 1, strings.Count(res.sarif, `"preexisting"`))
		assert.Equal(t, 2, strings.Count(res.sarif, `"ruleId"`), "SARIF keeps every result")
		assert.NotContains(t, res.stdout, "Revisión incompleta")
		assert.NotContains(t, res.stdout+res.stderr+res.sarif, oldToken)
		assert.NotContains(t, res.stdout+res.stderr+res.sarif, newToken)
	}
}

func TestIntegration_PullRequestWithOnlyAnOldSecret(t *testing.T) {
	clone, oldToken, _ := prClone(t, false)
	t.Setenv("GITHUB_BASE_REF", "main")

	res := scan(t, clone, onlyGitleaks+"fail_on: new\n")
	assert.Equal(t, 0, res.code, "an old secret must not block a PR when fail_on is new: %s", res.stderr)
	assert.Contains(t, res.stdout, "No hay hallazgos nuevos en este PR.")
	assert.Contains(t, res.stdout, "### Claves que ya estaban en el historial")
	assert.Contains(t, res.stdout, "settings.py:1", "the old secret is still shown")
	assert.Contains(t, res.stdout, "| CRITICAL | 1 |", "the counts keep including it")
	assert.NotContains(t, res.stdout, "✅")

	res = scan(t, clone, onlyGitleaks+"fail_on: all\n")
	assert.Equal(t, 1, res.code, res.stderr)
	assert.Contains(t, res.stdout, "### Claves que ya estaban en el historial")

	// Without fail_on the file behaves as before.
	res = scan(t, clone, onlyGitleaks)
	assert.Equal(t, 1, res.code, res.stderr)
	assert.NotContains(t, res.stdout+res.stderr+res.sarif, oldToken)
}

func TestIntegration_NoBaseRefKeepsTheOldLayout(t *testing.T) {
	clone, _, _ := prClone(t, true)
	t.Setenv("GITHUB_BASE_REF", "")

	res := scan(t, clone, onlyGitleaks)

	assert.Equal(t, 1, res.code, res.stderr)
	assert.NotContains(t, res.stdout, "###")
	assert.NotContains(t, res.sarif, "preexisting")

	res = scan(t, clone, onlyGitleaks+"fail_on: new\n")
	assert.Equal(t, 1, res.code, "without a base everything counts as new")
	assert.Contains(t, res.stderr, "fail_on=new")
}

func TestIntegration_UnknownBaseRefIsNeverAnError(t *testing.T) {
	clone, _, _ := prClone(t, true)
	t.Setenv("GITHUB_BASE_REF", "does-not-exist")

	res := scan(t, clone, onlyGitleaks+"fail_on: new\n")

	assert.Equal(t, 1, res.code, res.stderr)
	assert.Contains(t, res.stdout, "no se distingue entre claves nuevas y claves que ya estaban")
	assert.NotContains(t, res.stdout, "###")
}

func TestIntegration_ShallowCloneWithABaseGivesOnlyTheShallowNotice(t *testing.T) {
	src, _ := repoWithDeletedToken(t)
	clone := filepath.Join(t.TempDir(), "clone")
	git(t, src, "clone", "-q", "--depth", "1", "file://"+filepath.ToSlash(src), clone)
	t.Setenv("GITHUB_BASE_REF", "main")

	res := scan(t, clone, onlyGitleaks)

	assert.Equal(t, 0, res.code, res.stderr)
	assert.Contains(t, res.stdout, "clon superficial")
	assert.NotContains(t, res.stdout, "no se distingue")
}

// TestMain drops the base branch that GitHub sets when these tests run for a
// pull request: the temporary repositories have nothing to do with it. Tests
// that need a base set their own.
func TestMain(m *testing.M) {
	if err := os.Unsetenv(baseRefEnv); err != nil {
		panic(err)
	}
	os.Exit(m.Run())
}

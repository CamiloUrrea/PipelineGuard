//go:build integration

// Integration tests of `init --hook` and `pre-push`: real git and gitleaks, a
// local bare repository as the remote, and the hook calling a binary built from
// this source.
package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"pipelineguard/internal/scanners"
)

var (
	buildOnce sync.Once
	binDir    string
	buildErr  error
)

// builtBinDir compiles the CLI once and returns the folder that holds it.
func builtBinDir(t *testing.T) string {
	t.Helper()
	buildOnce.Do(func() {
		binDir, buildErr = os.MkdirTemp("", "pipelineguard-bin-*")
		if buildErr != nil {
			return
		}
		out, err := exec.Command("go", "build", "-o", filepath.Join(binDir, "pipelineguard"+exeSuffix()), ".").CombinedOutput()
		if err != nil {
			buildErr = &buildError{err: err, out: string(out)}
		}
	})
	require.NoError(t, buildErr)
	return binDir
}

type buildError struct {
	err error
	out string
}

func (e *buildError) Error() string { return e.err.Error() + ": " + e.out }

// hookEnv isolates the test from the user's git configuration and puts the built
// binary on PATH.
func hookEnv(t *testing.T) {
	t.Helper()
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_SYSTEM", os.DevNull)
	t.Setenv("PATH", builtBinDir(t)+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// run executes a command and returns its combined output and exit code.
func run(t *testing.T, dir string, name string, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err == nil {
		return string(out), 0
	}
	exitErr, ok := err.(*exec.ExitError)
	require.True(t, ok, "%v", err)
	return string(out), exitErr.ExitCode()
}

func gitCode(t *testing.T, dir string, args ...string) (string, int) {
	t.Helper()
	base := []string{"-c", "user.name=test", "-c", "user.email=test@example.invalid",
		"-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main"}
	return run(t, dir, "git", append(base, args...)...)
}

// hookRepo returns a work repository with the hook installed, and the bare
// repository it pushes to as "origin".
func hookRepo(t *testing.T) (work, remote string) {
	t.Helper()
	hookEnv(t)
	work, remote = t.TempDir(), filepath.Join(t.TempDir(), "remote.git")
	git(t, work, "init", "-q")
	git(t, filepath.Dir(remote), "init", "-q", "--bare", remote)
	git(t, work, "remote", "add", "origin", remote)

	out, code := run(t, work, "pipelineguard", "init", "--hook")
	require.Equal(t, 0, code, out)
	return work, remote
}

func remoteHas(t *testing.T, remote, ref string) bool {
	t.Helper()
	_, code := gitCode(t, remote, "rev-parse", "--verify", "--quiet", ref)
	return code == 0
}

func TestIntegration_HookCleanPushPasses(t *testing.T) {
	work, remote := hookRepo(t)
	commitFile(t, work, "a.txt", "hello\n")

	out, code := gitCode(t, work, "push", "origin", "main")

	assert.Equal(t, 0, code, out)
	assert.True(t, remoteHas(t, remote, "refs/heads/main"))
	assert.NotContains(t, out, "PipelineGuard")
}

func TestIntegration_HookNewSecretStopsThePush(t *testing.T) {
	work, remote := hookRepo(t)
	token := fakeToken(t)
	commitFile(t, work, "a.txt", "hello\n")
	git(t, work, "push", "-q", "origin", "main")
	commitFile(t, work, "settings.py", "token = \""+token+"\"\n")

	out, code := gitCode(t, work, "push", "origin", "main")

	assert.NotEqual(t, 0, code, out)
	assert.Contains(t, out, "PipelineGuard detuvo este push: hay 1 clave(s) nueva(s)")
	assert.Contains(t, out, "settings.py:1")
	assert.Contains(t, out, "git push --no-verify")
	assert.NotContains(t, out, token)
	head, _ := gitCode(t, work, "rev-parse", "HEAD")
	assert.NotContains(t, strings.TrimSpace(head), "fatal")
	assert.False(t, remoteHasCommit(t, remote, strings.TrimSpace(head)), "the remote must not get the commit")
}

func remoteHasCommit(t *testing.T, remote, oid string) bool {
	t.Helper()
	_, code := gitCode(t, remote, "cat-file", "-e", oid+"^{commit}")
	return code == 0
}

func TestIntegration_HookOldSecretOnTheRemoteDoesNotStopACleanPush(t *testing.T) {
	work, _ := hookRepo(t)
	token := fakeToken(t)
	commitFile(t, work, "settings.py", "token = \""+token+"\"\n")
	git(t, work, "push", "-q", "--no-verify", "origin", "main")
	commitFile(t, work, "b.txt", "clean\n")

	out, code := gitCode(t, work, "push", "origin", "main")

	assert.Equal(t, 0, code, out)
	assert.NotContains(t, out, "PipelineGuard")
}

func TestIntegration_HookSecretAddedAndDeletedInTheSamePushStops(t *testing.T) {
	work, _ := hookRepo(t)
	token := fakeToken(t)
	commitFile(t, work, "a.txt", "hello\n")
	git(t, work, "push", "-q", "origin", "main")
	commitFile(t, work, "settings.py", "token = \""+token+"\"\n")
	commitFile(t, work, "settings.py", "token = None\n")

	out, code := gitCode(t, work, "push", "origin", "main")

	assert.NotEqual(t, 0, code, out)
	assert.Contains(t, out, "PipelineGuard detuvo este push")
	assert.NotContains(t, out, token)
}

func TestIntegration_HookDeletingARemoteBranchPasses(t *testing.T) {
	work, remote := hookRepo(t)
	commitFile(t, work, "a.txt", "hello\n")
	git(t, work, "push", "-q", "origin", "main")
	git(t, work, "push", "-q", "origin", "main:old")
	require.True(t, remoteHas(t, remote, "refs/heads/old"))

	out, code := gitCode(t, work, "push", "origin", "--delete", "old")

	assert.Equal(t, 0, code, out)
	assert.False(t, remoteHas(t, remote, "refs/heads/old"))
}

func TestIntegration_HookFirstPushToEmptyRemoteWithASecretStops(t *testing.T) {
	work, remote := hookRepo(t)
	token := fakeToken(t)
	commitFile(t, work, "settings.py", "token = \""+token+"\"\n")

	out, code := gitCode(t, work, "push", "origin", "main")

	assert.NotEqual(t, 0, code, out)
	assert.Contains(t, out, "PipelineGuard detuvo este push")
	assert.NotContains(t, out, token)
	assert.False(t, remoteHas(t, remote, "refs/heads/main"))
}

func TestIntegration_HookNewBranchAndMergeAreReviewed(t *testing.T) {
	work, remote := hookRepo(t)
	token := fakeToken(t)
	commitFile(t, work, "a.txt", "hello\n")
	git(t, work, "push", "-q", "origin", "main")

	// A new branch that adds nothing passes.
	git(t, work, "branch", "same")
	out, code := gitCode(t, work, "push", "origin", "same")
	assert.Equal(t, 0, code, out)

	// A secret in a side branch that is merged into main: the merge is pushed.
	git(t, work, "switch", "-q", "-c", "feature")
	commitFile(t, work, "settings.py", "token = \""+token+"\"\n")
	git(t, work, "switch", "-q", "main")
	commitFile(t, work, "b.txt", "other\n")
	git(t, work, "merge", "-q", "--no-ff", "-m", "merge", "feature")

	out, code = gitCode(t, work, "push", "origin", "main")
	assert.NotEqual(t, 0, code, out)
	assert.Contains(t, out, "PipelineGuard detuvo este push")
	assert.NotContains(t, out, token)

	// The same secret on a new branch is stopped too.
	out, code = gitCode(t, work, "push", "origin", "feature")
	assert.NotEqual(t, 0, code, out)
	assert.False(t, remoteHas(t, remote, "refs/heads/feature"))
}

func TestIntegration_HookIgnorePathsLetsItThroughAndSaysSo(t *testing.T) {
	work, _ := hookRepo(t)
	token := fakeToken(t)
	require.NoError(t, os.WriteFile(filepath.Join(work, ".pipelineguard.yml"), []byte("ignore_paths:\n  - settings.py\n"), 0o644))
	commitFile(t, work, "settings.py", "token = \""+token+"\"\n")

	out, code := gitCode(t, work, "push", "origin", "main")

	assert.Equal(t, 0, code, out)
	assert.Contains(t, out, "se ignoraron 1 hallazgo(s) por ignore_paths")
	assert.NotContains(t, out, token)
}

func TestIntegration_HookGitleaksDisabledSaysSo(t *testing.T) {
	work, _ := hookRepo(t)
	token := fakeToken(t)
	require.NoError(t, os.WriteFile(filepath.Join(work, ".pipelineguard.yml"), []byte("scanners: {gitleaks: false}\n"), 0o644))
	commitFile(t, work, "settings.py", "token = \""+token+"\"\n")

	out, code := gitCode(t, work, "push", "origin", "main")

	assert.Equal(t, 0, code, out)
	assert.Contains(t, out, "no se revisaron claves")
}

func TestIntegration_HookGitleaksignoreStillWorks(t *testing.T) {
	work, _ := hookRepo(t)
	token := fakeToken(t)
	commitFile(t, work, "settings.py", "token = \""+token+"\"\n")
	// gitleaks names a finding commit:file:rule:line, which is what .gitleaksignore takes.
	head, code := run(t, work, "git", "rev-parse", "HEAD")
	require.Equal(t, 0, code, head)
	fingerprint := strings.TrimSpace(head) + ":settings.py:github-pat:1"
	require.NoError(t, os.WriteFile(filepath.Join(work, ".gitleaksignore"), []byte(fingerprint+"\n"), 0o644))

	out, code := gitCode(t, work, "push", "origin", "main")

	assert.Equal(t, 0, code, out)
}

func TestIntegration_HookToolFailureStopsThePush(t *testing.T) {
	work, remote := hookRepo(t)
	commitFile(t, work, "a.txt", "hello\n")
	require.NoError(t, os.WriteFile(filepath.Join(work, ".pipelineguard.yml"), []byte("fail_threshold: NOPE\n"), 0o644))

	out, code := gitCode(t, work, "push", "origin", "main")

	assert.NotEqual(t, 0, code, out)
	assert.Contains(t, out, "no se revisó nada")
	assert.Contains(t, out, "git push --no-verify")
	assert.False(t, remoteHas(t, remote, "refs/heads/main"))
}

func TestIntegration_HookWithoutTheBinaryWarnsAndLetsThePushThrough(t *testing.T) {
	work, remote := hookRepo(t)
	commitFile(t, work, "a.txt", "hello\n")
	// A PATH with git but without pipelineguard.
	gitPath, err := exec.LookPath("git")
	require.NoError(t, err)
	bin := filepath.Dir(gitPath)
	if runtime.GOOS != "windows" { // there, git has a folder of its own
		bin = t.TempDir()
		symlink(t, gitPath, filepath.Join(bin, "git"))
	}
	t.Setenv("PATH", bin)

	out, code := run(t, work, gitPath, "push", "origin", "main")

	assert.Equal(t, 0, code, out)
	assert.Contains(t, out, "NO se revisó")
	assert.True(t, remoteHas(t, remote, "refs/heads/main"))
}

// gitleaks exits 0 with an empty report when git fails under it; the review must
// see that as a failure, not as "no secrets".
func TestIntegration_GitleaksLogFailureIsDetected(t *testing.T) {
	hookEnv(t)
	dir := t.TempDir()
	git(t, dir, "init", "-q")
	commitFile(t, dir, "a.txt", "x\n")
	t.Chdir(dir)

	_, err := scanners.RunGitleaksLog(strings.Repeat("ab", 20) + " ^" + strings.Repeat("cd", 20))

	assert.Error(t, err)
}

// A secret typed while resolving a merge conflict is only in the merge commit,
// which plain `git log -p` does not show.
func TestIntegration_SecretAddedInAMergeResolutionIsFound(t *testing.T) {
	work, remote := hookRepo(t)
	commitFile(t, work, "src/a.txt", "base\n")
	out, code := gitCode(t, work, "push", "origin", "main")
	require.Equal(t, 0, code, out)

	git(t, work, "checkout", "-q", "-b", "other")
	commitFile(t, work, "src/a.txt", "other\n")
	git(t, work, "checkout", "-q", "main")
	commitFile(t, work, "src/a.txt", "main\n")
	_, code = gitCode(t, work, "merge", "-q", "other")
	require.NotZero(t, code, "the merge must conflict")
	token := fakeToken(t)
	commitFile(t, work, "src/a.txt", "token = \""+token+"\"\n")

	out, code = gitCode(t, work, "push", "origin", "main")
	assert.NotZero(t, code, out)
	assert.Contains(t, out, "src/a.txt:1")
	assert.NotContains(t, out, "./src/a.txt")
	assert.NotContains(t, out, token)
	assert.False(t, remoteHas(t, remote, "refs/heads/other"))

	res := scan(t, work, onlyGitleaks)
	assert.Equal(t, 1, res.code, res.stderr)
	assert.Contains(t, res.stdout, "| src/a.txt:1 |")

	code, report := runCheckIn(t, work, checkOptions{offline: true})
	assert.NotZero(t, code)
	assert.Contains(t, report, "src/a.txt:1 (commit ")
}

// exeSuffix is the extension Windows needs to find the binary on PATH.
func exeSuffix() string {
	if runtime.GOOS == "windows" {
		return ".exe"
	}
	return ""
}

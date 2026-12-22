package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"pipelineguard/internal/config"
	"pipelineguard/internal/gitrepo"
)

// gitIn runs git in dir, isolated from the developer's own configuration.
func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "user.name=test", "-c", "user.email=test@example.invalid",
		"-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main"}, args...)...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	require.NoErrorf(t, err, "git %v: %s", args, out)
	return strings.TrimSpace(string(out))
}

// newGitRepo creates a repository with one commit and moves the test into it.
func newGitRepo(t *testing.T) string {
	t.Helper()
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_SYSTEM", os.DevNull)
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	gitIn(t, dir, "init", "-q")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "a.txt"), []byte("x\n"), 0o644))
	gitIn(t, dir, "add", "-A")
	gitIn(t, dir, "commit", "-q", "-m", "first")
	t.Chdir(dir)
	return dir
}

func initRun(t *testing.T, opts initOptions) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	both := func(string) (string, error) { return "/bin/x", nil }
	code = runInit(opts, new(gitrepo.Repo), both, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestConfigTemplateIsTheDefaultConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".pipelineguard.yml")
	require.NoError(t, os.WriteFile(path, []byte(configTemplate), 0o644))

	cfg, err := config.Load(path)
	require.NoError(t, err)
	assert.Equal(t, config.DefaultConfig(), cfg)
}

func TestInit_CreatesConfigAndSuggestsHook(t *testing.T) {
	dir := newGitRepo(t)
	sub := filepath.Join(dir, "sub")
	require.NoError(t, os.Mkdir(sub, 0o755))
	t.Chdir(sub)

	code, stdout, stderr := initRun(t, initOptions{})

	assert.Equal(t, 0, code, stderr)
	assert.FileExists(t, filepath.Join(dir, ".pipelineguard.yml"), "created at the root, not in the subfolder")
	assert.NoFileExists(t, filepath.Join(sub, ".pipelineguard.yml"))
	assert.Contains(t, stdout, "pipelineguard init --hook")
	assert.NoFileExists(t, filepath.Join(dir, ".git", "hooks", "pre-push"))
}

func TestInit_OutsideARepoIsAnError(t *testing.T) {
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CEILING_DIRECTORIES", filepath.Dir(t.TempDir()))
	t.Chdir(t.TempDir())

	code, _, stderr := initRun(t, initOptions{})

	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "repositorio de git")
	assert.Contains(t, stderr, "git init")
	for _, internals := range []string{"exit status", "rev-parse", "stderr"} {
		assert.NotContains(t, stderr, internals, "only our own sentence")
	}
}

func TestInit_BareRepositoryAndGitDirAreExplained(t *testing.T) {
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	bare := filepath.Join(t.TempDir(), "bare.git")
	gitIn(t, filepath.Dir(bare), "init", "-q", "--bare", bare)
	t.Chdir(bare)

	code, _, stderr := initRun(t, initOptions{})

	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "carpeta de trabajo")
	assert.NotContains(t, stderr, "exit status")
}

type failingRepo struct{ err error }

func (f failingRepo) Root() (string, error)           { return "", f.err }
func (f failingRepo) HooksDir() (string, bool, error) { return "", false, f.err }

func TestInit_OtherGitErrorsKeepTheirDetail(t *testing.T) {
	var out, errOut bytes.Buffer
	repo := failingRepo{errors.New("finding the repository root: git rev-parse: exit status 128 (stderr: detected dubious ownership)")}

	code := runInit(initOptions{}, repo, func(string) (string, error) { return "", nil }, &out, &errOut)

	assert.Equal(t, 2, code)
	assert.Contains(t, errOut.String(), "dubious ownership", "the person needs it")
}

func TestInit_ExistingConfigIsKept(t *testing.T) {
	dir := newGitRepo(t)
	path := filepath.Join(dir, ".pipelineguard.yml")
	require.NoError(t, os.WriteFile(path, []byte("enforce: true\n"), 0o644))

	code, stdout, _ := initRun(t, initOptions{})

	assert.Equal(t, 0, code)
	assert.Contains(t, stdout, "ya existe")
	got, _ := os.ReadFile(path)
	assert.Equal(t, "enforce: true\n", string(got))
}

func TestInit_InvalidExistingConfigFailsButIsKept(t *testing.T) {
	dir := newGitRepo(t)
	path := filepath.Join(dir, ".pipelineguard.yml")
	require.NoError(t, os.WriteFile(path, []byte("fail_threshold: NOPE\n"), 0o644))

	code, _, stderr := initRun(t, initOptions{hook: true})

	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "no es válido")
	got, _ := os.ReadFile(path)
	assert.Equal(t, "fail_threshold: NOPE\n", string(got))
	assert.FileExists(t, filepath.Join(dir, ".git", "hooks", "pre-push"), "the hook does not depend on the config")
}

func TestInit_ConfigSymlinkIsNeverFollowed(t *testing.T) {
	dir := newGitRepo(t)
	target := filepath.Join(t.TempDir(), "victim")
	symlink(t, target, filepath.Join(dir, ".pipelineguard.yml"))

	code, _, _ := initRun(t, initOptions{})

	assert.Equal(t, 0, code)
	assert.NoFileExists(t, target, "a dangling symlink must not be written through")
}

func TestInit_MissingScannersAreNamed(t *testing.T) {
	newGitRepo(t)
	var out, errOut bytes.Buffer
	look := func(name string) (string, error) {
		if name == "trivy" {
			return "", errors.New("not found")
		}
		return "/bin/" + name, nil
	}

	code := runInit(initOptions{}, new(gitrepo.Repo), look, &out, &errOut)

	assert.Equal(t, 0, code)
	assert.Contains(t, out.String(), "trivy no está instalado")
	assert.NotContains(t, out.String(), "gitleaks no está instalado")
}

func TestInit_BothFlagsAreAnError(t *testing.T) {
	dir := newGitRepo(t)

	code, _, stderr := initRun(t, initOptions{hook: true, removeHook: true})

	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "no se pueden usar juntos")
	assert.NoFileExists(t, filepath.Join(dir, ".pipelineguard.yml"))
}

func TestInit_HookInstallRefreshAndRemove(t *testing.T) {
	dir := newGitRepo(t)
	hook := filepath.Join(dir, ".git", "hooks", "pre-push")

	code, _, stderr := initRun(t, initOptions{hook: true})
	require.Equal(t, 0, code, stderr)
	info, err := os.Stat(hook)
	require.NoError(t, err)
	if runtime.GOOS != "windows" { // Windows has no permission bits to compare
		assert.Equal(t, os.FileMode(0o755), info.Mode().Perm())
	}
	got, _ := os.ReadFile(hook)
	assert.Equal(t, hookScript, string(got))

	// Refresh: an old version of our hook is replaced.
	require.NoError(t, os.WriteFile(hook, []byte("#!/bin/sh\n"+hookMarker+"\necho old\n"), 0o755))
	code, stdout, stderr := initRun(t, initOptions{hook: true})
	assert.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "Actualicé")
	got, _ = os.ReadFile(hook)
	assert.Equal(t, hookScript, string(got))

	code, _, stderr = initRun(t, initOptions{removeHook: true})
	assert.Equal(t, 0, code, stderr)
	assert.NoFileExists(t, hook)

	code, stdout, _ = initRun(t, initOptions{removeHook: true})
	assert.Equal(t, 0, code)
	assert.Contains(t, stdout, "nada que quitar")
}

func TestInit_ForeignHookIsNeverTouched(t *testing.T) {
	dir := newGitRepo(t)
	hook := filepath.Join(dir, ".git", "hooks", "pre-push")
	require.NoError(t, os.MkdirAll(filepath.Dir(hook), 0o755))
	require.NoError(t, os.WriteFile(hook, []byte("#!/bin/sh\necho mine\n"), 0o755))

	code, _, stderr := initRun(t, initOptions{hook: true})
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, `pipelineguard pre-push "$@"`)

	code, _, stderr = initRun(t, initOptions{removeHook: true})
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "no es de PipelineGuard")

	got, _ := os.ReadFile(hook)
	assert.Equal(t, "#!/bin/sh\necho mine\n", string(got))
}

func TestInit_HookThatIsASymlinkIsForeign(t *testing.T) {
	dir := newGitRepo(t)
	hooks := filepath.Join(dir, ".git", "hooks")
	require.NoError(t, os.MkdirAll(hooks, 0o755))
	target := filepath.Join(t.TempDir(), "real-hook")
	require.NoError(t, os.WriteFile(target, []byte("#!/bin/sh\n"+hookMarker+"\n"), 0o755))
	symlink(t, target, filepath.Join(hooks, "pre-push"))

	code, _, _ := initRun(t, initOptions{hook: true})
	assert.Equal(t, 2, code)
	code, _, _ = initRun(t, initOptions{removeHook: true})
	assert.Equal(t, 2, code)
	assert.FileExists(t, target)
}

func TestInit_HooksPathInsideTheRepoIsHonoured(t *testing.T) {
	dir := newGitRepo(t)
	gitIn(t, dir, "config", "core.hooksPath", ".husky")

	code, _, stderr := initRun(t, initOptions{hook: true})

	assert.Equal(t, 0, code, stderr)
	assert.FileExists(t, filepath.Join(dir, ".husky", "pre-push"))
	assert.NoFileExists(t, filepath.Join(dir, ".git", "hooks", "pre-push"))
}

func TestInit_GlobalHooksPathIsRefused(t *testing.T) {
	dir := newGitRepo(t)
	outside := t.TempDir()
	gitIn(t, dir, "config", "core.hooksPath", outside)

	code, _, stderr := initRun(t, initOptions{hook: true})
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "fuera de este repositorio")
	assert.NoFileExists(t, filepath.Join(outside, "pre-push"))

	code, _, _ = initRun(t, initOptions{removeHook: true})
	assert.Equal(t, 2, code)
}

func TestInit_LinkedWorktreeInstallsInTheSharedHooksFolder(t *testing.T) {
	dir := newGitRepo(t)
	wt := filepath.Join(t.TempDir(), "wt")
	gitIn(t, dir, "worktree", "add", "-q", "-b", "other", wt)
	t.Chdir(wt)

	code, _, stderr := initRun(t, initOptions{hook: true})

	assert.Equal(t, 0, code, stderr)
	assert.FileExists(t, filepath.Join(dir, ".git", "hooks", "pre-push"))
	assert.FileExists(t, filepath.Join(wt, ".pipelineguard.yml"), "the config goes to the root of the work tree")
}

func TestHookScript(t *testing.T) {
	assert.True(t, strings.HasPrefix(hookScript, "#!/bin/sh\n"))
	assert.Contains(t, hookScript, "\n"+hookMarker+"\n")
	assert.Contains(t, hookScript, `exec pipelineguard pre-push "$@"`)
	assert.Contains(t, hookScript, "NO se revisó")
}

// symlink creates a symlink, or skips the test where that needs a privilege the
// machine does not give (Windows without developer mode).
func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("cannot create symlinks on this Windows machine: %v", err)
		}
		require.NoError(t, err)
	}
}

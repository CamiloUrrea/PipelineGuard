package gitrepo

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// git runs a git command in dir, isolated from the developer's own config.
func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	base := []string{"-c", "user.name=test", "-c", "user.email=test@example.invalid",
		"-c", "commit.gpgsign=false", "-c", "core.autocrlf=false", "-c", "init.defaultBranch=main"}
	cmd := exec.Command("git", append(base, args...)...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	require.NoErrorf(t, err, "git %v: %s", args, out)
	return strings.TrimSpace(string(out))
}

// commitFile writes content to name, commits it and returns the commit id.
func commitFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "-m", "change "+name)
	return git(t, dir, "rev-parse", "HEAD")
}

func newRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	git(t, dir, "init", "-q")
	return dir
}

func TestIsShallow(t *testing.T) {
	src := newRepo(t)
	commitFile(t, src, "a.txt", "one\n")
	commitFile(t, src, "a.txt", "two\n")

	t.Run("full history", func(t *testing.T) {
		t.Chdir(src)
		shallow, err := new(Repo).IsShallow()
		require.NoError(t, err)
		assert.False(t, shallow)
	})

	t.Run("depth 1 clone", func(t *testing.T) {
		clone := filepath.Join(t.TempDir(), "clone")
		git(t, src, "clone", "-q", "--depth", "1", "file://"+filepath.ToSlash(src), clone)
		t.Chdir(clone)
		shallow, err := new(Repo).IsShallow()
		require.NoError(t, err)
		assert.True(t, shallow)
	})

	t.Run("not a repository", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("GIT_CEILING_DIRECTORIES", filepath.Dir(dir))
		t.Chdir(dir)
		_, err := new(Repo).IsShallow()
		assert.Error(t, err, "an unreadable repository must never look like a complete one")
	})
}

func TestCurrentLine(t *testing.T) {
	dir := newRepo(t)
	first := commitFile(t, dir, "src/app.txt", "zero\nkept\nremoved\n")
	commitFile(t, dir, "src/app.txt", "new\nzero\nkept\n")
	commitFile(t, dir, "with space.txt", "x\n")
	goneCommit := commitFile(t, dir, "gone.txt", "x\n")
	git(t, dir, "mv", "gone.txt", "renamed.txt")
	git(t, dir, "commit", "-q", "-m", "rename")

	// Paths are relative to the root, whatever the current directory is.
	t.Chdir(filepath.Join(dir, "src"))
	repo := new(Repo)

	line, ok, err := repo.CurrentLine("src/app.txt", first, 2)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, 3, line, "the line moved down by one")

	_, ok, err = repo.CurrentLine("src/app.txt", first, 3)
	require.NoError(t, err)
	assert.False(t, ok, "the line was removed")

	_, ok, err = repo.CurrentLine("gone.txt", goneCommit, 1)
	require.NoError(t, err)
	assert.False(t, ok, "the file is not in HEAD")
}

func TestCurrentLine_GitFailureIsAnError(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("GIT_CEILING_DIRECTORIES", filepath.Dir(dir))
	t.Chdir(dir)

	repo := new(Repo)
	for range 2 { // the second call is served from the cache
		_, _, err := repo.CurrentLine("a.txt", strings.Repeat("a", 40), 1)
		assert.Error(t, err)
	}
}

func TestParseBlame_ContentCannotLookLikeAHeader(t *testing.T) {
	id := strings.Repeat("a", 40)
	other := strings.Repeat("b", 40)
	out := id + " 4 7 1\nauthor t\nfilename f\n\t" + other + " 1 1 1\n"

	assert.Equal(t, map[origin]int{{commit: id, line: 4}: 7}, parseBlame([]byte(out)))
}

func TestFilesAndWorktreeIndex(t *testing.T) {
	dir := newRepo(t)
	commitFile(t, dir, ".gitignore", "ignored.txt\n")
	commitFile(t, dir, "tracked.txt", "one\n")
	for name, content := range map[string]string{
		"tracked.txt": "two\n", "new file.txt": "new\n", "ignored.txt": "secret\n",
	} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644))
	}
	before := git(t, dir, "status", "--porcelain")
	t.Chdir(dir)
	repo := new(Repo)

	tracked, untracked, err := repo.Files()
	require.NoError(t, err)
	assert.Equal(t, []string{".gitignore", "tracked.txt"}, tracked)
	assert.Equal(t, []string{"new file.txt"}, untracked)

	index, cleanup, err := repo.WorktreeIndex()
	require.NoError(t, err)
	diff, err := runGitEnv(dir, []string{"GIT_INDEX_FILE=" + index}, "diff", "-U0")
	require.NoError(t, err)
	assert.Contains(t, string(diff), "+two")
	assert.Contains(t, string(diff), "+new")
	assert.NotContains(t, string(diff), "secret")

	cleanup()
	assert.NoFileExists(t, index)
	assert.Equal(t, before, git(t, dir, "status", "--porcelain"), "the user's index must not change")
}

func TestWorktreeIndex_RepositoryWithoutIndex(t *testing.T) {
	dir := newRepo(t)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "a.txt"), []byte("a\n"), 0o644))
	t.Chdir(dir)

	_, cleanup, err := new(Repo).WorktreeIndex()
	require.NoError(t, err)
	cleanup()
}

func TestCommitsSince(t *testing.T) {
	src := newRepo(t)
	old1 := commitFile(t, src, "a.txt", "one\n")
	old2 := commitFile(t, src, "a.txt", "two\n")
	clone := filepath.Join(t.TempDir(), "clone")
	git(t, src, "clone", "-q", "file://"+filepath.ToSlash(src), clone)
	git(t, clone, "checkout", "-q", "-b", "feature")
	added1 := commitFile(t, clone, "b.txt", "x\n")
	added2 := commitFile(t, clone, "b.txt", "y\n")
	t.Chdir(clone)

	t.Run("only what the branch adds", func(t *testing.T) {
		commits, err := new(Repo).CommitsSince("main")
		require.NoError(t, err)
		assert.Equal(t, map[string]bool{added1: true, added2: true}, commits)
		assert.False(t, commits[old1])
		assert.False(t, commits[old2])
	})

	t.Run("nothing when HEAD is the base", func(t *testing.T) {
		git(t, clone, "checkout", "-q", "main")
		defer git(t, clone, "checkout", "-q", "feature")
		commits, err := new(Repo).CommitsSince("main")
		require.NoError(t, err)
		assert.Empty(t, commits)
	})

	t.Run("unknown base is an error", func(t *testing.T) {
		_, err := new(Repo).CommitsSince("nope")
		assert.Error(t, err)
	})

	t.Run("a name that looks like an option is just an unknown branch", func(t *testing.T) {
		_, err := new(Repo).CommitsSince("--all")
		assert.Error(t, err)
	})
}

func TestRoot_OutsideARepositoryHasOnlyOurSentence(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("GIT_CEILING_DIRECTORIES", filepath.Dir(dir))
	t.Chdir(dir)

	_, err := new(Repo).Root()
	require.ErrorIs(t, err, ErrNotRepository)
	assert.NotContains(t, err.Error(), "exit status")
	assert.NotContains(t, err.Error(), "stderr")

	// git's message follows the user's language: ours must not depend on it.
	t.Setenv("LANG", "es_ES.UTF-8")
	t.Setenv("LC_ALL", "es_ES.UTF-8")
	_, err = new(Repo).Root()
	assert.ErrorIs(t, err, ErrNotRepository)
}

func TestRoot_BareRepositoryAndGitDir(t *testing.T) {
	bare := filepath.Join(t.TempDir(), "bare.git")
	git(t, filepath.Dir(bare), "init", "-q", "--bare", bare)
	t.Chdir(bare)
	_, err := new(Repo).Root()
	assert.ErrorIs(t, err, ErrNoWorkTree)

	dir := newRepo(t)
	t.Chdir(filepath.Join(dir, ".git"))
	_, err = new(Repo).Root()
	assert.ErrorIs(t, err, ErrNoWorkTree)
}

func TestClassifyRootError_OtherErrorsKeepTheirDetail(t *testing.T) {
	assert.Nil(t, classifyRootError("fatal: detected dubious ownership in repository at '/x'"))
	assert.ErrorIs(t, classifyRootError("fatal: not a git repository (or any of the parent directories): .git"), ErrNotRepository)
}

func TestGitlinks(t *testing.T) {
	dir := newRepo(t)
	commitFile(t, dir, "a.txt", "one\n")
	// A gitlink needs no real submodule and no .gitmodules.
	git(t, dir, "update-index", "--add", "--cacheinfo", "160000,"+strings.Repeat("a", 40)+",libs/dep one")
	git(t, dir, "update-index", "--add", "--cacheinfo", "160000,"+strings.Repeat("b", 40)+",tools")
	t.Chdir(filepath.Join(dir))

	links, err := new(Repo).Gitlinks()
	require.NoError(t, err)
	assert.Equal(t, []string{"libs/dep one", "tools"}, links)
}

func TestGitlinks_NoneInAnOrdinaryRepository(t *testing.T) {
	dir := newRepo(t)
	commitFile(t, dir, "a.txt", "one\n")
	t.Chdir(dir)
	links, err := new(Repo).Gitlinks()
	require.NoError(t, err)
	assert.Empty(t, links)
}

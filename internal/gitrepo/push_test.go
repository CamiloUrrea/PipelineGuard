package gitrepo

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	zero40 = "0000000000000000000000000000000000000000"
	oidA   = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

func TestParsePushRefs(t *testing.T) {
	refs, err := ParsePushRefs(strings.NewReader(
		"refs/heads/main " + oidA + " refs/heads/main " + zero40 + "\n\n" +
			"(delete) " + zero40 + " refs/heads/old " + oidA + "\n"))
	require.NoError(t, err)
	require.Len(t, refs, 2)
	assert.False(t, refs[0].IsDeletion())
	assert.True(t, refs[1].IsDeletion())
	assert.Equal(t, oidA, refs[1].RemoteOID)

}

func TestParsePushRefs_Malformed(t *testing.T) {
	for name, input := range map[string]string{
		"few fields": "refs/heads/main " + oidA + " refs/heads/main\n",
		"not hex":    "a " + strings.Repeat("g", 40) + " b " + zero40 + "\n",
		"short oid":  "a abc b " + zero40 + "\n",
		"option":     "a --upload-pack=x b " + zero40 + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParsePushRefs(strings.NewReader(input))
			assert.Error(t, err)
		})
	}
}

// pushRepo returns a repository with a remote "origin" whose tracking branch is
// at the first commit, plus the ids of three commits on main.
func pushRepo(t *testing.T) (dir string, c1, c2, c3 string) {
	t.Helper()
	isolateGit(t)
	dir = newRepo(t)
	c1 = commitFile(t, dir, "a.txt", "1\n")
	git(t, dir, "remote", "add", "origin", "file:///nonexistent")
	git(t, dir, "update-ref", "refs/remotes/origin/main", c1)
	c2 = commitFile(t, dir, "a.txt", "2\n")
	c3 = commitFile(t, dir, "a.txt", "3\n")
	return dir, c1, c2, c3
}

func push(local, remote string) PushRef {
	return PushRef{LocalRef: "refs/heads/main", LocalOID: local, RemoteRef: "refs/heads/main", RemoteOID: remote}
}

func TestPushRange_OnlyNewCommits(t *testing.T) {
	dir, c1, _, c3 := pushRepo(t)
	t.Chdir(dir)

	opts, empty, err := new(Repo).PushRange("origin", []PushRef{push(c3, c1)})
	require.NoError(t, err)
	assert.False(t, empty)
	assert.Equal(t, c3+" ^"+c1, opts)
}

func TestPushRange_NothingNew(t *testing.T) {
	dir, c1, _, _ := pushRepo(t)
	t.Chdir(dir)

	_, empty, err := new(Repo).PushRange("origin", []PushRef{push(c1, c1)})
	require.NoError(t, err)
	assert.True(t, empty)
}

func TestPushRange_DeletionIsSkipped(t *testing.T) {
	dir, c1, _, _ := pushRepo(t)
	t.Chdir(dir)

	_, empty, err := new(Repo).PushRange("origin", []PushRef{push(zero40, c1)})
	require.NoError(t, err)
	assert.True(t, empty)
}

func TestPushRange_FirstPushHasNoBoundary(t *testing.T) {
	dir := newRepo(t)
	c1 := commitFile(t, dir, "a.txt", "1\n")
	c2 := commitFile(t, dir, "a.txt", "2\n")
	t.Chdir(dir)

	opts, empty, err := new(Repo).PushRange("origin", []PushRef{push(c2, zero40)})
	require.NoError(t, err)
	assert.False(t, empty)
	assert.Equal(t, c2, opts, "no remote, so the whole history is new (and %s with it)", c1)
}

func TestPushRange_URLUsesOnlyTheRemoteOIDs(t *testing.T) {
	dir, c1, _, c3 := pushRepo(t)
	t.Chdir(dir)
	url := "file:///nonexistent"

	// The URL is not a remote name, so the tracking ref of origin does not count.
	opts, _, err := new(Repo).PushRange(url, []PushRef{push(c3, zero40)})
	require.NoError(t, err)
	assert.Equal(t, c3, opts)

	// A remote oid that exists locally does.
	opts, _, err = new(Repo).PushRange(url, []PushRef{push(c3, c1)})
	require.NoError(t, err)
	assert.Equal(t, c3+" ^"+c1, opts)

	// One that does not exist locally is ignored.
	opts, _, err = new(Repo).PushRange(url, []PushRef{push(c3, oidA)})
	require.NoError(t, err)
	assert.Equal(t, c3, opts)
}

func TestPushRange_OptionLikeRemoteNameIsNeverUsed(t *testing.T) {
	dir, _, _, c3 := pushRepo(t)
	t.Chdir(dir)

	opts, _, err := new(Repo).PushRange("--all", []PushRef{push(c3, zero40)})
	require.NoError(t, err)
	assert.Equal(t, c3, opts)
}

func TestPushRange_MissingObjectIsAnError(t *testing.T) {
	dir, _, _, _ := pushRepo(t)
	t.Chdir(dir)

	_, _, err := new(Repo).PushRange("origin", []PushRef{push(oidA, zero40)})
	assert.Error(t, err)
}

func TestPushRange_AnnotatedTagIsPeeled(t *testing.T) {
	dir, c1, _, c3 := pushRepo(t)
	git(t, dir, "tag", "-a", "-m", "v", "v1", c3)
	tag := git(t, dir, "rev-parse", "v1")
	t.Chdir(dir)

	opts, _, err := new(Repo).PushRange("origin", []PushRef{{LocalRef: "refs/tags/v1", LocalOID: tag, RemoteRef: "refs/tags/v1", RemoteOID: zero40}})
	require.NoError(t, err)
	assert.Equal(t, c3+" ^"+c1, opts)
}

func TestHooksDir(t *testing.T) {
	isolateGit(t)
	dir := newRepo(t)
	commitFile(t, dir, "a.txt", "1\n")
	t.Chdir(dir)

	t.Run("default", func(t *testing.T) {
		got, inside, err := new(Repo).HooksDir()
		require.NoError(t, err)
		assert.True(t, inside)
		assert.Equal(t, resolveExisting(filepath.Join(dir, ".git", "hooks")), resolveExisting(got))
	})

	t.Run("relative core.hooksPath inside the repo", func(t *testing.T) {
		git(t, dir, "config", "core.hooksPath", ".husky")
		defer git(t, dir, "config", "--unset", "core.hooksPath")
		sub := filepath.Join(dir, "sub")
		require.NoError(t, os.MkdirAll(sub, 0o755))
		t.Chdir(sub)

		got, inside, err := new(Repo).HooksDir()
		require.NoError(t, err)
		assert.True(t, inside)
		assert.Equal(t, resolveExisting(filepath.Join(dir, ".husky")), resolveExisting(got))
	})

	t.Run("global core.hooksPath outside the repo", func(t *testing.T) {
		outside := t.TempDir()
		git(t, dir, "config", "core.hooksPath", outside)
		defer git(t, dir, "config", "--unset", "core.hooksPath")

		got, inside, err := new(Repo).HooksDir()
		require.NoError(t, err)
		assert.False(t, inside)
		assert.Equal(t, resolveExisting(outside), resolveExisting(got))
	})

	t.Run("linked worktree uses the common hooks folder", func(t *testing.T) {
		wt := filepath.Join(t.TempDir(), "wt")
		git(t, dir, "worktree", "add", "-q", "-b", "other", wt)
		t.Chdir(wt)

		got, inside, err := new(Repo).HooksDir()
		require.NoError(t, err)
		assert.True(t, inside, "the hooks live in the main repository's .git, not in the worktree")
		assert.Equal(t, resolveExisting(filepath.Join(dir, ".git", "hooks")), resolveExisting(got))
	})
}

func TestIsInside(t *testing.T) {
	base := t.TempDir()
	assert.True(t, IsInside(filepath.Join(base, "a", "b"), base))
	assert.True(t, IsInside(base, base))
	assert.False(t, IsInside(filepath.Dir(base), base))
	assert.False(t, IsInside(base+"-x", base))

	link := filepath.Join(base, "link")
	symlink(t, t.TempDir(), link)
	assert.False(t, IsInside(filepath.Join(link, "hooks"), base), "a symlink that leaves the folder is outside")
}

// git prints paths with forward slashes even on Windows ("C:/x/y"), so both
// spellings must give the same answer.
func TestIsInside_MixedSeparators(t *testing.T) {
	base := t.TempDir()
	slashed := filepath.ToSlash(base)
	assert.True(t, IsInside(filepath.Join(base, "a", "hooks"), slashed))
	assert.True(t, IsInside(slashed+"/a/hooks", base))
	assert.False(t, IsInside(slashed+"-x/hooks", base))
	assert.False(t, IsInside(filepath.ToSlash(filepath.Dir(base)), slashed))
}

// isolateGit keeps the developer's own git configuration out of the test.
func isolateGit(t *testing.T) {
	t.Helper()
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_SYSTEM", os.DevNull)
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

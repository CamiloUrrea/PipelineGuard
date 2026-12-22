package gitrepo

import (
	"fmt"
	"path/filepath"
	"strings"
)

// HooksDir returns the absolute folder where git looks for hooks, as `git
// rev-parse --git-path hooks` reports it (so core.hooksPath and linked
// worktrees are honoured). inside is false when that folder is outside this
// repository's git dir and work tree: a global core.hooksPath, shared by every
// repository of the user.
func (r *Repo) HooksDir() (dir string, inside bool, err error) {
	root, err := r.Root()
	if err != nil {
		return "", false, err
	}
	out, err := runGit(root, "rev-parse", "--git-path", "hooks")
	if err != nil {
		return "", false, fmt.Errorf("finding the hooks folder: %w", err)
	}
	dir = strings.TrimRight(string(out), "\r\n")
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(root, dir)
	}
	gitDir, err := runGit(root, "rev-parse", "--absolute-git-dir")
	if err != nil {
		return "", false, fmt.Errorf("finding the git dir: %w", err)
	}
	common, err := runGit(root, "rev-parse", "--path-format=absolute", "--git-common-dir")
	if err != nil {
		return "", false, fmt.Errorf("finding the common git dir: %w", err)
	}
	return dir, IsInside(dir, root,
		strings.TrimRight(string(gitDir), "\r\n"), strings.TrimRight(string(common), "\r\n")), nil
}

// IsInside reports whether path is one of the folders or below one of them,
// following symlinks in the part of the path that exists.
func IsInside(path string, folders ...string) bool {
	path = resolveExisting(path)
	for _, f := range folders {
		rel, err := filepath.Rel(resolveExisting(f), path)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// resolveExisting resolves symlinks in the longest existing prefix of path.
func resolveExisting(path string) string {
	path = filepath.Clean(path)
	var rest []string
	for p := path; ; {
		if resolved, err := filepath.EvalSymlinks(p); err == nil {
			for i := len(rest) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, rest[i])
			}
			return resolved
		}
		parent := filepath.Dir(p)
		if parent == p {
			return path
		}
		rest = append(rest, filepath.Base(p))
		p = parent
	}
}

// Package gitrepo answers the few questions PipelineGuard needs to ask git about
// the repository in the current directory: whether its history is complete, where
// a line reported by gitleaks at some commit is now, and which files have work
// that is not committed.
package gitrepo

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// gitTimeout bounds every git call; none of them should come close to it.
const gitTimeout = time.Minute

// Repo is the git repository that contains the current directory. The zero
// value is ready to use. It is not safe for concurrent use.
type Repo struct {
	root string
	// blames caches the parsed blame of each file; a nil entry means git could
	// not blame it.
	blames map[string]*fileBlame
}

// origin identifies a line by the commit that introduced it and its line number
// in that commit, which is exactly how gitleaks reports a finding.
type origin struct {
	commit string
	line   int
}

// fileBlame maps the origin of every line of a file to its line in HEAD.
type fileBlame struct {
	current map[origin]int
}

// IsShallow reports whether the repository is a shallow clone, i.e. whether part
// of its history is missing. An error means git cannot read the repository.
func (r *Repo) IsShallow() (bool, error) {
	out, err := runGit("", "rev-parse", "--is-shallow-repository")
	if err != nil {
		return false, fmt.Errorf("checking whether the clone is shallow: %w", err)
	}
	return strings.TrimSpace(string(out)) == "true", nil
}

// CommitsSince returns the ids of the commits that HEAD has and the base branch
// of the remote does not (`git rev-list origin/<base>..HEAD`): in a pull
// request, the commits it adds. The full ref is used so that a branch name can
// never be read as an option. An error means git could not tell, for instance
// because origin/<base> was not fetched; the caller must not assume an answer.
func (r *Repo) CommitsSince(base string) (map[string]bool, error) {
	out, err := runGit("", "rev-list", "refs/remotes/origin/"+base+"..HEAD", "--")
	if err != nil {
		return nil, fmt.Errorf("listing the commits since %q: %w", base, err)
	}
	commits := make(map[string]bool)
	for id := range strings.FieldsSeq(string(out)) {
		commits[id] = true
	}
	return commits, nil
}

// ErrNotRepository is returned by Root when the current directory is not inside
// a git repository. Its text is for the user; git's own message is dropped.
var ErrNotRepository = errors.New("esta carpeta no está dentro de un repositorio de git")

// ErrNoWorkTree is returned by Root when the current directory is in a
// repository that has no work tree to review: a bare repository or the .git
// folder itself.
var ErrNoWorkTree = errors.New("esta carpeta es un repositorio sin carpeta de trabajo (bare) o está dentro de .git: entra en la carpeta del proyecto")

// classifyRootError recognises, from git's message in English, the two errors
// that ErrNotRepository and ErrNoWorkTree describe. Any other message returns
// nil, because its detail (for instance "dubious ownership") is what the user
// needs.
func classifyRootError(msg string) error {
	switch {
	case strings.Contains(msg, "not a git repository"):
		return ErrNotRepository
	case strings.Contains(msg, "must be run in a work tree"):
		return ErrNoWorkTree
	}
	return nil
}

// Root returns the absolute path of the repository's top directory.
func (r *Repo) Root() (string, error) {
	if r.root == "" {
		out, err := runGit("", "rev-parse", "--show-toplevel")
		if err != nil {
			// git's message depends on the user's language: ask again, only to
			// classify the failure, in a way that can be recognised.
			if _, probe := runGitEnv("", []string{"LC_ALL=C", "LANGUAGE=C"}, "rev-parse", "--show-toplevel"); probe != nil {
				if known := classifyRootError(probe.Error()); known != nil {
					return "", known
				}
			}
			return "", fmt.Errorf("finding the repository root: %w", err)
		}
		r.root = strings.TrimRight(string(out), "\r\n")
	}
	return r.root, nil
}

// Files lists the files git tracks and the ones it neither tracks nor ignores,
// relative to the repository root.
func (r *Repo) Files() (tracked, untracked []string, err error) {
	root, err := r.Root()
	if err != nil {
		return nil, nil, err
	}
	out, err := runGit(root, "ls-files", "-z")
	if err != nil {
		return nil, nil, fmt.Errorf("listing tracked files: %w", err)
	}
	tracked = splitNUL(out)
	out, err = runGit(root, "ls-files", "-z", "--others", "--exclude-standard")
	if err != nil {
		return nil, nil, fmt.Errorf("listing untracked files: %w", err)
	}
	return tracked, splitNUL(out), nil
}

// Gitlinks lists the submodules: the entries of the index with mode 160000, as
// paths relative to the repository root. .gitmodules is not consulted, so a
// submodule without it is listed too.
func (r *Repo) Gitlinks() ([]string, error) {
	root, err := r.Root()
	if err != nil {
		return nil, err
	}
	out, err := runGit(root, "ls-files", "-s", "-z")
	if err != nil {
		return nil, fmt.Errorf("listing submodules: %w", err)
	}
	var links []string
	// Each entry is "<mode> <object> <stage>\t<path>".
	for _, entry := range splitNUL(out) {
		info, path, ok := strings.Cut(entry, "\t")
		if ok && strings.HasPrefix(info, "160000 ") {
			links = append(links, path)
		}
	}
	return links, nil
}

func splitNUL(out []byte) []string {
	var names []string
	for name := range strings.SplitSeq(string(out), "\x00") {
		if name != "" {
			names = append(names, name)
		}
	}
	return names
}

// WorktreeIndex creates a throwaway copy of the index where every untracked,
// not ignored file is marked "intent to add". With it, `git diff` shows those
// files whole, so a single diff covers all the work that is not staged. The
// user's own index is never touched. Call cleanup when done.
func (r *Repo) WorktreeIndex() (path string, cleanup func(), err error) {
	root, err := r.Root()
	if err != nil {
		return "", nil, err
	}
	out, err := runGit(root, "rev-parse", "--git-path", "index")
	if err != nil {
		return "", nil, fmt.Errorf("finding the index: %w", err)
	}
	source := strings.TrimRight(string(out), "\r\n")
	if !filepath.IsAbs(source) {
		source = filepath.Join(root, source)
	}

	dir, err := os.MkdirTemp("", "pipelineguard-index-*")
	if err != nil {
		return "", nil, fmt.Errorf("creating a temp dir for the index: %w", err)
	}
	cleanup = func() { _ = os.RemoveAll(dir) }

	path = filepath.Join(dir, "index")
	content, err := os.ReadFile(source)
	// A repository where nothing was ever added has no index yet.
	if err == nil {
		err = os.WriteFile(path, content, 0o600)
	} else if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	if err == nil {
		_, err = runGitEnv(root, []string{"GIT_INDEX_FILE=" + path}, "add", "--intent-to-add", "--", ".")
	}
	if err != nil {
		cleanup()
		return "", nil, fmt.Errorf("preparing a temporary index: %w", err)
	}
	return path, cleanup, nil
}

// CurrentLine finds where a line introduced by commit, at the given line of
// file (relative to the repository root), is in HEAD.
//
// It returns (n, true, nil) when the line survives, now at line n; (0, false,
// nil) when it no longer exists in that file; and an error when git could not
// tell, in which case the caller must not assume either.
func (r *Repo) CurrentLine(file, commit string, line int) (int, bool, error) {
	blame, err := r.blame(file)
	if err != nil {
		return 0, false, err
	}
	n, ok := blame.current[origin{commit: commit, line: line}]
	return n, ok, nil
}

func (r *Repo) blame(file string) (*fileBlame, error) {
	if b, cached := r.blames[file]; cached {
		if b == nil {
			return nil, fmt.Errorf("git could not blame %q", file)
		}
		return b, nil
	}

	b, err := r.loadBlame(file)
	if r.blames == nil {
		r.blames = make(map[string]*fileBlame)
	}
	r.blames[file] = b
	return b, err
}

func (r *Repo) loadBlame(file string) (*fileBlame, error) {
	if _, err := r.Root(); err != nil {
		return nil, err
	}

	// ls-tree prints nothing, without failing, when the file is not in HEAD.
	out, err := runGit(r.root, "--literal-pathspecs", "ls-tree", "--name-only", "HEAD", "--", file)
	if err != nil {
		return nil, fmt.Errorf("looking up %q in HEAD: %w", file, err)
	}
	if len(bytes.TrimSpace(out)) == 0 {
		return &fileBlame{}, nil
	}

	out, err = runGit(r.root, "blame", "--porcelain", "HEAD", "--", file)
	if err != nil {
		return nil, fmt.Errorf("blaming %q: %w", file, err)
	}
	return &fileBlame{current: parseBlame(out)}, nil
}

// parseBlame reads `git blame --porcelain`. Every line of the file is announced
// by a "<commit> <original line> <current line> [<group size>]" header; the
// content itself is prefixed with a tab, so it can never look like a header.
func parseBlame(out []byte) map[origin]int {
	current := make(map[origin]int)
	sc := bufio.NewScanner(bytes.NewReader(out))
	// Minified files have very long lines.
	sc.Buffer(nil, len(out)+1)
	for sc.Scan() {
		fields := strings.Split(sc.Text(), " ")
		if len(fields) < 3 || len(fields) > 4 || !isObjectID(fields[0]) {
			continue
		}
		original, errOriginal := strconv.Atoi(fields[1])
		now, errNow := strconv.Atoi(fields[2])
		if errOriginal != nil || errNow != nil {
			continue
		}
		current[origin{commit: fields[0], line: original}] = now
	}
	return current
}

// isObjectID reports whether s has the shape of a full SHA-1 or SHA-256 id.
func isObjectID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	return strings.Trim(s, "0123456789abcdef") == ""
}

// runGit runs git in dir (the current directory when empty) and returns stdout.
func runGit(dir string, args ...string) ([]byte, error) {
	return runGitEnv(dir, nil, args...)
}

// runGitEnv is runGit with extra environment variables.
func runGitEnv(dir string, env []string, args ...string) ([]byte, error) {
	return runGitFull(dir, env, "", args...)
}

// runGitIn is runGit with stdin.
func runGitIn(dir, stdin string, args ...string) ([]byte, error) {
	return runGitFull(dir, nil, stdin, args...)
}

func runGitFull(dir string, env []string, stdin string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), gitTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.Output()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return nil, fmt.Errorf("git %s: %w (stderr: %s)",
				args[0], err, strings.TrimSpace(string(exitErr.Stderr)))
		}
		return nil, fmt.Errorf("git %s: %w", args[0], err)
	}
	return out, nil
}

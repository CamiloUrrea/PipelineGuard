// Package gitrepo answers the few questions PipelineGuard needs to ask git about
// the repository in the current directory: whether its history is complete, and
// whether a line reported by gitleaks at some commit still exists in HEAD.
package gitrepo

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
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
	if r.root == "" {
		out, err := runGit("", "rev-parse", "--show-toplevel")
		if err != nil {
			return nil, fmt.Errorf("finding the repository root: %w", err)
		}
		r.root = strings.TrimRight(string(out), "\r\n")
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
	ctx, cancel := context.WithTimeout(context.Background(), gitTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir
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

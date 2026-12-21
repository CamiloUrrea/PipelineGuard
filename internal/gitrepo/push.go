package gitrepo

import (
	"bufio"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
)

// PushRef is one line git writes to a pre-push hook:
// `<local ref> <local oid> <remote ref> <remote oid>`.
type PushRef struct {
	LocalRef, LocalOID, RemoteRef, RemoteOID string
}

// IsDeletion reports whether the push removes the remote ref.
func (p PushRef) IsDeletion() bool { return isZeroOID(p.LocalOID) }

func isZeroOID(s string) bool { return strings.Trim(s, "0") == "" }

// ParsePushRefs reads the pre-push lines from r. Anything that does not have
// four fields, or whose ids are not full hex object ids, is an error: the caller
// must not guess what git meant to push.
func ParsePushRefs(r io.Reader) ([]PushRef, error) {
	var refs []PushRef
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 4 {
			return nil, fmt.Errorf("pre-push line %d: expected 4 fields, got %d", n, len(f))
		}
		if !isObjectID(f[1]) || !isObjectID(f[3]) {
			return nil, fmt.Errorf("pre-push line %d: object ids are not hexadecimal", n)
		}
		refs = append(refs, PushRef{LocalRef: f[0], LocalOID: f[1], RemoteRef: f[2], RemoteOID: f[3]})
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("reading the pre-push lines: %w", err)
	}
	return refs, nil
}

// remoteNameRE is what a remote name must look like to be used in a ref path.
var remoteNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// PushRange finds the commits a push adds and returns them as the arguments of a
// `git log`: the pushed tips followed by `^<oid>` for the commits that are
// already on the remote. Only hex ids are ever returned, so the result is safe
// to hand to a tool that splits it on spaces. empty is true when the push adds
// no commit.
//
// A commit is "already on the remote" when it is reachable from a
// refs/remotes/<remote>/* ref or from a remote oid the push reports that exists
// locally. When remote is not the name of a configured remote (git passes the
// URL as both arguments when pushing to a bare URL), only the second rule
// applies. Deletions and tips that are not commits are skipped.
func (r *Repo) PushRange(remote string, refs []PushRef) (logOpts string, empty bool, err error) {
	root, err := r.Root()
	if err != nil {
		return "", false, err
	}

	var tips, known []string
	for _, ref := range refs {
		if ref.IsDeletion() {
			continue
		}
		tip, ok, err := commitOf(root, ref.LocalOID)
		if err != nil {
			return "", false, err
		}
		if ok && !slices.Contains(tips, tip) {
			tips = append(tips, tip)
		}
		if !isZeroOID(ref.RemoteOID) {
			if old, ok, err := commitOf(root, ref.RemoteOID); err == nil && ok {
				known = append(known, old)
			}
		}
	}
	if len(tips) == 0 {
		return "", true, nil
	}

	if remoteNameRE.MatchString(remote) {
		out, err := runGit(root, "remote")
		if err != nil {
			return "", false, fmt.Errorf("listing the remotes: %w", err)
		}
		if slices.Contains(strings.Fields(string(out)), remote) {
			out, err := runGit(root, "for-each-ref", "--format=%(objectname)", "refs/remotes/"+remote+"/")
			if err != nil {
				return "", false, fmt.Errorf("listing the refs of remote %q: %w", remote, err)
			}
			for id := range strings.FieldsSeq(string(out)) {
				if isObjectID(id) {
					known = append(known, id)
				}
			}
		}
	}
	slices.Sort(known)
	known = slices.Compact(known)

	// The ids go through stdin, which has no length limit. --boundary also lists
	// the excluded commits the new ones build on, so the result stays small even
	// when the remote has thousands of refs.
	var stdin strings.Builder
	for _, id := range known {
		stdin.WriteString("^" + id + "\n")
	}
	var used, boundary []string
	for _, tip := range tips {
		out, err := runGitIn(root, stdin.String()+tip+"\n", "rev-list", "--boundary", "--stdin")
		if err != nil {
			return "", false, fmt.Errorf("listing the commits of the push: %w", err)
		}
		added := false
		for line := range strings.FieldsSeq(string(out)) {
			if id, isBoundary := strings.CutPrefix(line, "-"); isBoundary {
				if isObjectID(id) {
					boundary = append(boundary, id)
				}
			} else if isObjectID(line) {
				added = true
			}
		}
		if added {
			used = append(used, tip)
		}
	}
	if len(used) == 0 {
		return "", true, nil
	}
	slices.Sort(boundary)
	boundary = slices.Compact(boundary)

	parts := slices.Clone(used)
	for _, id := range boundary {
		parts = append(parts, "^"+id)
	}
	return strings.Join(parts, " "), false, nil
}

// commitOf resolves an object id to a commit, peeling annotated tags. ok is
// false for an object that is not (or does not point to) a commit; an error
// means the object is not in this repository.
func commitOf(root, oid string) (id string, ok bool, err error) {
	out, err := runGit(root, "cat-file", "-t", oid)
	if err != nil {
		return "", false, fmt.Errorf("the object %s is not in this repository: %w", oid, err)
	}
	switch strings.TrimSpace(string(out)) {
	case "commit":
		return oid, true, nil
	case "tag":
		out, err := runGit(root, "rev-parse", "--verify", "--quiet", oid+"^{commit}")
		if err != nil {
			return "", false, nil // a tag of a tree or a blob has nothing to scan
		}
		id := strings.TrimSpace(string(out))
		return id, isObjectID(id), nil
	default:
		return "", false, nil
	}
}

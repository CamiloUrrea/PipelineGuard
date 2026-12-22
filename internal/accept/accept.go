// Package accept handles .pipelineguard-accepted.yml, the file where a person
// records that they reviewed a finding and chose to live with it until a date.
//
// It loads and validates the file, says which findings it hides and appends new
// entries. It never scans anything. Findings are matched one by one through a
// stable key (see KeyFor), never by title or by group, so accepting a finding
// can only hide that finding: a different secret, a new CVE or another file
// still shows up. See docs/accept.md.
package accept

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"pipelineguard/internal/parsers"
)

// FileName is the name of the file, at the repository root.
const FileName = ".pipelineguard-accepted.yml"

const (
	// MaxReasonLen is the longest reason `pipelineguard accept` writes.
	MaxReasonLen = 200
	// DefaultDays is how long an acceptance lasts when --until is not given.
	DefaultDays = 90
	// maxFileSize is the biggest accepted file that is read.
	maxFileSize = 1 << 20
	// minIDDigits is how many hex digits an ID has unless two items collide.
	minIDDigits = 8
	dateLayout  = "2006-01-02"
)

// Entry is one accepted finding (or group of findings that `check` showed as one
// item). Until is the last day it is valid, as YYYY-MM-DD.
type Entry struct {
	ID     string
	Title  string
	Reason string
	Until  string
	Keys   []string
}

var (
	idPattern   = regexp.MustCompile(`^pg-[0-9a-f]{8,64}$`)
	keyPrefixes = []string{"gitleaks:", "trivy:", "file:", "browser:"}
)

// KeyFor returns the stable key of a scanner finding, or "" when it cannot be
// told apart from others (a gitleaks finding without fingerprint) and so cannot
// be accepted.
//
//	gitleaks:<fingerprint>                      commit, file, rule and line
//	trivy:<file>:<package>@<version>:<rule>     a new CVE or version is a new key
func KeyFor(f parsers.Finding) string {
	switch f.Tool {
	case "gitleaks":
		if f.Fingerprint == "" {
			return ""
		}
		return "gitleaks:" + f.Fingerprint
	case "trivy":
		return fmt.Sprintf("trivy:%s:%s@%s:%s", f.File, f.Package, f.InstalledVersion, f.Rule)
	}
	return ""
}

// FileKey is the key of a sensitive file (.env, private keys).
func FileKey(path string) string { return "file:" + path }

// BrowserKey is the key of a private-looking variable exposed to the browser in
// one file. A variable that appears in two files has two keys.
func BrowserKey(name, file string) string { return "browser:" + name + ":" + file }

// validKey reports whether key has a known prefix and something after it. Its
// content is not restricted: file names can hold any character.
func validKey(key string) bool {
	for _, p := range keyPrefixes {
		if rest, ok := strings.CutPrefix(key, p); ok {
			return rest != ""
		}
	}
	return false
}

// IDs returns the ID of each key set: "pg-" and the first 8 hex digits of the
// SHA-256 of its sorted keys. Only when two different sets of one run share
// those digits do the colliding ones get more, until they differ. Two items
// with the same keys get the same ID. A set with no keys has no ID ("").
func IDs(keySets [][]string) []string {
	full := make([]string, len(keySets))
	for i, keys := range keySets {
		full[i] = fullHash(keys)
	}
	return assignIDs(full)
}

// assignIDs shortens each full hash to the fewest digits (at least 8) that no
// different hash shares.
func assignIDs(full []string) []string {
	ids := make([]string, len(full))
	for i, h := range full {
		if h == "" {
			continue
		}
		n := minIDDigits
		for n < len(h) && slices.ContainsFunc(full, func(o string) bool {
			return o != h && o != "" && strings.HasPrefix(o, h[:n])
		}) {
			n++
		}
		ids[i] = "pg-" + h[:n]
	}
	return ids
}

func fullHash(keys []string) string {
	if len(keys) == 0 {
		return ""
	}
	sorted := slices.Clone(keys)
	slices.Sort(sorted)
	sorted = slices.Compact(sorted)
	h := sha256.New()
	for _, k := range sorted {
		h.Write([]byte(k))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ParseDate reads a YYYY-MM-DD date as midnight in loc.
func ParseDate(s string, loc *time.Location) (time.Time, error) {
	t, err := time.ParseInLocation(dateLayout, s, loc)
	if err != nil {
		return time.Time{}, fmt.Errorf("la fecha %q no tiene el formato AAAA-MM-DD", oneLine(s))
	}
	return t, nil
}

// today is the start of the current day in now's time zone.
func today(now time.Time) time.Time {
	y, m, d := now.Date()
	return time.Date(y, m, d, 0, 0, 0, 0, now.Location())
}

// DefaultUntil is the date an acceptance lasts until by default.
func DefaultUntil(now time.Time) string {
	return today(now).AddDate(0, 0, DefaultDays).Format(dateLayout)
}

// ValidateUntil checks that until is a real date after today and at most one
// year from today.
func ValidateUntil(until string, now time.Time) error {
	t, err := ParseDate(until, now.Location())
	if err != nil {
		return err
	}
	base := today(now)
	switch {
	case !t.After(base):
		return fmt.Errorf("la fecha %s ya pasó o es hoy: debe ser futura", until)
	case t.After(base.AddDate(1, 0, 0)):
		return fmt.Errorf("la fecha %s está a más de un año: elige una más cercana y vuelve a aceptar cuando venza", until)
	}
	return nil
}

// ValidateReason checks the reason of `pipelineguard accept`: not empty, one
// line, at most MaxReasonLen characters and no control characters.
func ValidateReason(reason string) error {
	switch {
	case strings.TrimSpace(reason) == "":
		return fmt.Errorf("el motivo no puede estar vacío")
	case utf8.RuneCountInString(reason) > MaxReasonLen:
		return fmt.Errorf("el motivo tiene más de %d caracteres", MaxReasonLen)
	case !utf8.ValidString(reason):
		return fmt.Errorf("el motivo no es texto UTF-8 válido")
	case strings.ContainsFunc(reason, unicode.IsControl):
		return fmt.Errorf("el motivo debe ser una sola línea, sin caracteres de control")
	}
	return nil
}

// expiresAt is the first instant at which an entry is no longer valid: the
// start of the day after Until, in the clock's time zone.
func expiresAt(until string, loc *time.Location) (time.Time, error) {
	t, err := ParseDate(until, loc)
	if err != nil {
		return time.Time{}, err
	}
	return t.AddDate(0, 0, 1), nil
}

// oneLine keeps text that comes from a file safe to put in a message.
func oneLine(s string) string {
	clean := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(clean), " ")
}

// Set is the loaded file, as seen at one instant. The zero value, and a nil
// *Set, accept nothing. It counts what it hides, so one Set serves one review.
// It is not safe for concurrent use.
type Set struct {
	entries []Entry
	expires []time.Time
	byKey   map[string][]int
	now     time.Time

	hidden int
	back   map[int]bool
}

func newSet(entries []Entry, now time.Time) (*Set, error) {
	s := &Set{entries: entries, now: now, byKey: make(map[string][]int), back: make(map[int]bool)}
	for i, e := range entries {
		end, err := expiresAt(e.Until, now.Location())
		if err != nil {
			return nil, err
		}
		s.expires = append(s.expires, end)
		for _, k := range e.Keys {
			s.byKey[k] = append(s.byKey[k], i)
		}
	}
	return s, nil
}

// Entries returns the entries of the file, in file order.
func (s *Set) Entries() []Entry {
	if s == nil {
		return nil
	}
	return slices.Clone(s.entries)
}

// Hide reports whether the finding with this key is accepted and the
// acceptance has not expired, and counts it. When the key belongs only to
// expired entries the finding stays visible and those entries are remembered
// (see Expired). An empty key is never hidden.
func (s *Set) Hide(key string) bool {
	if s == nil || key == "" {
		return false
	}
	var expired []int
	for _, i := range s.byKey[key] {
		if s.now.Before(s.expires[i]) {
			s.hidden++
			return true
		}
		expired = append(expired, i)
	}
	for _, i := range expired {
		s.back[i] = true
	}
	return false
}

// Hidden is how many findings Hide has hidden.
func (s *Set) Hidden() int {
	if s == nil {
		return 0
	}
	return s.hidden
}

// Expired is how many expired entries had a finding that came back, as seen by
// Hide.
func (s *Set) Expired() int {
	if s == nil {
		return 0
	}
	return len(s.back)
}

// AcceptedLine is the line that says how many findings were hidden. It is the
// same in every output. It is empty when nothing was hidden.
func AcceptedLine(hidden int) string {
	if hidden <= 0 {
		return ""
	}
	return fmt.Sprintf("%d hallazgo(s) aceptado(s) en %s.", hidden, FileName)
}

// ExpiredLine says that acceptances ran out and their findings are shown again.
// It is empty when none did.
func ExpiredLine(expired int) string {
	if expired <= 0 {
		return ""
	}
	return fmt.Sprintf("%d aceptación(es) de %s venció(ieron): sus hallazgos vuelven a aparecer.", expired, FileName)
}

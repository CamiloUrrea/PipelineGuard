package accept

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"pipelineguard/internal/parsers"
)

// clock is 2026-12-21 10:00 in a fixed zone, so the tests do not depend on the
// machine's time zone.
var zone = time.FixedZone("test", -5*3600)

func at(s string) time.Time {
	t, err := time.ParseInLocation("2006-01-02 15:04:05", s, zone)
	if err != nil {
		panic(err)
	}
	return t
}

var now = at("2026-12-21 10:00:00")

func write(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), FileName)
	require.NoError(t, os.WriteFile(p, []byte(content), 0o644))
	return p
}

const valid = `# Hallazgos aceptados. Los crea ` + "`pipelineguard accept`" + `.
accepted:
  # first one
  - id: pg-1a2b3c4d
    title: "Token de GitHub en docs/example.md"
    reason: "Es un valor falso del tutorial"
    until: 2027-03-21
    keys:
      - "gitleaks:abc:docs/example.md:github-pat:3"
`

func TestLoad_MissingFileAcceptsNothing(t *testing.T) {
	set, err := Load(filepath.Join(t.TempDir(), FileName), now)
	require.NoError(t, err)
	assert.False(t, set.Hide("gitleaks:x"))
	assert.Zero(t, set.Hidden())
}

func TestLoad_ValidFile(t *testing.T) {
	set, err := Load(write(t, valid), now)
	require.NoError(t, err)
	require.Len(t, set.Entries(), 1)
	assert.Equal(t, "2027-03-21", set.Entries()[0].Until, "an unquoted date is read as text")
	assert.True(t, set.Hide("gitleaks:abc:docs/example.md:github-pat:3"))
	assert.Equal(t, 1, set.Hidden())
}

func TestLoad_EmptyFilesAcceptNothing(t *testing.T) {
	for _, content := range []string{"", "# only a comment\n", "accepted:\n", "accepted: []\n"} {
		set, err := Load(write(t, content), now)
		require.NoError(t, err, content)
		assert.Empty(t, set.Entries())
	}
}

func TestLoad_InvalidFilesNameTheEntry(t *testing.T) {
	entry := func(fields ...string) string {
		return "accepted:\n  - " + strings.Join(fields, "\n    ") + "\n"
	}
	id := `id: pg-1a2b3c4d`
	title := `title: "t"`
	reason := `reason: "r"`
	until := `until: 2027-03-21`
	keys := "keys:\n      - \"file:.env\""

	cases := map[string]struct{ content, want string }{
		"unknown field":   {entry(id, title, reason, until, keys, "extra: 1"), "entrada 1 (pg-1a2b3c4d)"},
		"unknown top":     {"other: 1\n", "campo desconocido"},
		"missing id":      {entry(title, reason, until, keys), "falta el campo `id`"},
		"missing title":   {entry(id, reason, until, keys), "falta el campo `title`"},
		"missing reason":  {entry(id, title, until, keys), "falta el campo `reason`"},
		"missing until":   {entry(id, title, reason, keys), "falta el campo `until`"},
		"missing keys":    {entry(id, title, reason, until), "falta el campo `keys`"},
		"empty reason":    {entry(id, title, `reason: "  "`, until, keys), "`reason` está vacío"},
		"empty keys":      {entry(id, title, reason, until, "keys: []"), "`keys` está vacío"},
		"bad date":        {entry(id, title, reason, `until: 2027-02-30`, keys), "AAAA-MM-DD"},
		"unpadded date":   {entry(id, title, reason, `until: 2027-3-1`, keys), "AAAA-MM-DD"},
		"bad key":         {entry(id, title, reason, until, "keys:\n      - \"nope:x\""), "no tiene un prefijo válido"},
		"empty key rest":  {entry(id, title, reason, until, "keys:\n      - \"file:\""), "no tiene un prefijo válido"},
		"bad id":          {entry(`id: nope`, title, reason, until, keys), "pg-<hex>"},
		"not a list":      {"accepted: 5\n", "debe ser una lista"},
		"two documents":   {valid + "---\naccepted: []\n", "más de un documento"},
		"not yaml":        {"accepted: [\n", "no es YAML válido"},
		"duplicate field": {entry(id, id, title, reason, until, keys), "repetido"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Load(write(t, c.content), now)
			require.Error(t, err)
			assert.Contains(t, err.Error(), c.want)
		})
	}

	_, err := Load(write(t, valid+strings.TrimPrefix(valid, "# Hallazgos aceptados. Los crea `pipelineguard accept`.\naccepted:\n")), now)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "id está repetido")
}

func TestLoad_RefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.yml")
	require.NoError(t, os.WriteFile(target, []byte(valid), 0o644))
	link := filepath.Join(dir, FileName)
	symlink(t, target, link)
	_, err := Load(link, now)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "enlaces simbólicos")
}

func TestExpiry_ValidThroughTheEndOfTheDay(t *testing.T) {
	path := write(t, valid)
	key := "gitleaks:abc:docs/example.md:github-pat:3"

	for when, hidden := range map[string]bool{
		"2027-03-20 23:59:59": true,
		"2027-03-21 00:00:00": true,
		"2027-03-21 23:59:59": true,
		"2027-03-22 00:00:00": false,
		"2027-04-01 12:00:00": false,
	} {
		set, err := Load(path, at(when))
		require.NoError(t, err)
		assert.Equal(t, hidden, set.Hide(key), when)
		if hidden {
			assert.Zero(t, set.Expired(), when)
		} else {
			assert.Equal(t, 1, set.Expired(), when)
			assert.Zero(t, set.Hidden(), when)
		}
	}
}

func TestExpired_CountsEntriesOnceAndOnlyWhenTheirFindingsAreBack(t *testing.T) {
	path := write(t, valid)
	set, err := Load(path, at("2028-01-01 00:00:00"))
	require.NoError(t, err)
	assert.Zero(t, set.Expired(), "no finding asked about it: nothing came back")
	set.Hide("gitleaks:other")
	assert.Zero(t, set.Expired())
	set.Hide("gitleaks:abc:docs/example.md:github-pat:3")
	set.Hide("gitleaks:abc:docs/example.md:github-pat:3")
	assert.Equal(t, 1, set.Expired())
}

func TestNilSetAcceptsNothing(t *testing.T) {
	var set *Set
	assert.False(t, set.Hide("file:.env"))
	assert.Zero(t, set.Hidden())
	assert.Zero(t, set.Expired())
	assert.Empty(t, set.Entries())
}

func TestHide_EmptyKeyIsNeverHidden(t *testing.T) {
	set, err := Load(write(t, valid), now)
	require.NoError(t, err)
	assert.False(t, set.Hide(""))
}

func TestKeys(t *testing.T) {
	assert.Equal(t, "gitleaks:c:a.py:r:1", KeyFor(parsers.Finding{Tool: "gitleaks", Fingerprint: "c:a.py:r:1"}))
	assert.Empty(t, KeyFor(parsers.Finding{Tool: "gitleaks"}), "no fingerprint, no key")
	assert.Equal(t, "trivy:package-lock.json:lodash@4.17.0:CVE-1", KeyFor(parsers.Finding{
		Tool: "trivy", File: "package-lock.json", Package: "lodash", InstalledVersion: "4.17.0", Rule: "CVE-1"}))
	assert.NotEqual(t,
		KeyFor(parsers.Finding{Tool: "trivy", File: "f", Package: "p", InstalledVersion: "1", Rule: "CVE-1"}),
		KeyFor(parsers.Finding{Tool: "trivy", File: "f", Package: "p", InstalledVersion: "1", Rule: "CVE-2"}), "a new CVE is a new key")
	assert.Equal(t, "file:.env", FileKey(".env"))
	assert.Equal(t, "browser:VITE_X_SECRET:src/a.ts", BrowserKey("VITE_X_SECRET", "src/a.ts"))
}

func TestIDs(t *testing.T) {
	ids := IDs([][]string{{"file:a", "file:b"}, {"file:b", "file:a"}, {"file:a"}, nil})
	assert.Regexp(t, `^pg-[0-9a-f]{8}$`, ids[0])
	assert.Equal(t, ids[0], ids[1], "the order of the keys does not matter")
	assert.NotEqual(t, ids[0], ids[2])
	assert.Empty(t, ids[3], "no keys, no ID")
}

func TestAssignIDs_CollisionsGetMoreDigits(t *testing.T) {
	a := "aaaaaaaa11" + strings.Repeat("0", 54)
	b := "aaaaaaaa22" + strings.Repeat("0", 54)
	c := "bbbbbbbb33" + strings.Repeat("0", 54)
	ids := assignIDs([]string{a, b, c, a})
	assert.Equal(t, "pg-aaaaaaaa1", ids[0])
	assert.Equal(t, "pg-aaaaaaaa2", ids[1])
	assert.Equal(t, "pg-bbbbbbbb", ids[2], "only the colliding ones grow")
	assert.Equal(t, ids[0], ids[3], "the same keys are not a collision")
}

func TestDates(t *testing.T) {
	assert.Equal(t, "2027-03-21", DefaultUntil(at("2026-12-21 23:59:00")))
	assert.NoError(t, ValidateUntil("2026-12-22", now))
	assert.NoError(t, ValidateUntil("2027-12-21", now), "exactly one year is allowed")
	assert.Error(t, ValidateUntil("2026-12-21", now), "today is not in the future")
	assert.Error(t, ValidateUntil("2026-12-20", now))
	assert.Error(t, ValidateUntil("2027-12-22", now))
	assert.Error(t, ValidateUntil("2027-13-01", now))
	assert.Error(t, ValidateUntil("mañana", now))
}

func TestValidateReason(t *testing.T) {
	assert.NoError(t, ValidateReason("Es un valor falso"))
	assert.NoError(t, ValidateReason(strings.Repeat("ñ", MaxReasonLen)))
	for _, bad := range []string{"", "   ", "a\nb", "a\tb", "a\x1b[31mb", "a\x00b", strings.Repeat("a", MaxReasonLen+1)} {
		assert.Error(t, ValidateReason(bad), "%q", bad)
	}
}

func newEntry(id string, keys ...string) Entry {
	return Entry{ID: id, Title: "Token en a.md", Reason: "falso", Until: "2027-03-21", Keys: keys}
}

func TestAdd_CreatesTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	updated, err := Add(path, newEntry("pg-1a2b3c4d", "gitleaks:b", "gitleaks:a"), now)
	require.NoError(t, err)
	assert.False(t, updated)

	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(string(raw), "# Hallazgos aceptados. Los crea `pipelineguard accept`.\n"), string(raw))
	assert.Contains(t, string(raw), "until: 2027-03-21\n", "the date is not quoted")

	set, err := Load(path, now)
	require.NoError(t, err)
	assert.Equal(t, []Entry{newEntry("pg-1a2b3c4d", "gitleaks:a", "gitleaks:b")}, set.Entries())
	info, err := os.Stat(path)
	require.NoError(t, err)
	if runtime.GOOS != "windows" { // Windows has no permission bits to compare
		assert.Equal(t, os.FileMode(0o644), info.Mode().Perm())
	}
}

func TestAdd_KeepsEntriesAndComments(t *testing.T) {
	path := write(t, valid+"  # trailing note\n")
	_, err := Add(path, newEntry("pg-aaaaaaaa", "file:.env"), now)
	require.NoError(t, err)

	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	for _, want := range []string{
		"# Hallazgos aceptados. Los crea `pipelineguard accept`.",
		"# first one",
		"# trailing note",
		"Es un valor falso del tutorial",
		`"file:.env"`,
	} {
		assert.Contains(t, string(raw), want)
	}
	set, err := Load(path, now)
	require.NoError(t, err)
	require.Len(t, set.Entries(), 2)
	assert.Equal(t, "pg-1a2b3c4d", set.Entries()[0].ID)
	assert.Equal(t, "pg-aaaaaaaa", set.Entries()[1].ID)
}

func TestAdd_CommentOnlyAndEmptyListFiles(t *testing.T) {
	for _, content := range []string{"# mis notas\n", "# mis notas", "accepted:\n", "accepted: []\n", "---\n"} {
		path := write(t, content)
		_, err := Add(path, newEntry("pg-1a2b3c4d", "file:.env"), now)
		require.NoError(t, err, content)
		raw, _ := os.ReadFile(path)
		if strings.HasPrefix(content, "#") {
			assert.True(t, strings.HasPrefix(string(raw), "# mis notas\n"), string(raw))
		}
		set, err := Load(path, now)
		require.NoError(t, err, string(raw))
		assert.Len(t, set.Entries(), 1)
	}
}

func TestAdd_HostileTextRoundTrips(t *testing.T) {
	hostile := []string{
		`Archivo "con comillas" y 'simples'`,
		"con # almohadilla y: dos puntos",
		"línea uno\nlínea dos\r\n- id: pg-ffffffff\nkeys: []",
		"- guion al inicio",
		"{llaves}: [corchetes] &ancla *alias !etiqueta",
		"tab\tesc\x1b[31m nul-free",
		"emoji 🔑 y ñandú",
		"null", "true", "123", "2027-01-01", "~",
	}
	for _, text := range hostile {
		path := filepath.Join(t.TempDir(), FileName)
		e := Entry{ID: "pg-1a2b3c4d", Title: text, Reason: "r", Until: "2027-03-21",
			Keys: []string{"file:" + text, "browser:" + text + ":" + text}}
		_, err := Add(path, e, now)
		require.NoError(t, err, text)
		set, err := Load(path, now)
		require.NoError(t, err, text)
		require.Len(t, set.Entries(), 1, text)
		got := set.Entries()[0]
		assert.Equal(t, text, got.Title)
		assert.True(t, set.Hide("file:"+text), text)
		assert.Len(t, got.Keys, 2)

		// A second entry on top of the hostile one keeps both.
		_, err = Add(path, newEntry("pg-bbbbbbbb", "file:other"), now)
		require.NoError(t, err, text)
		set, err = Load(path, now)
		require.NoError(t, err)
		assert.Len(t, set.Entries(), 2)
		assert.Equal(t, text, set.Entries()[0].Title)
	}
}

func TestAdd_UpdatesAnExpiredEntryAndRefusesAValidOne(t *testing.T) {
	path := write(t, valid)

	_, err := Add(path, Entry{ID: "pg-1a2b3c4d", Title: "x", Reason: "otra", Until: "2027-04-01", Keys: []string{"file:z"}}, now)
	require.Error(t, err, "still valid")
	assert.Contains(t, err.Error(), "ya está aceptado hasta 2027-03-21")

	later := at("2027-03-22 08:00:00")
	updated, err := Add(path, Entry{ID: "pg-1a2b3c4d", Title: "x", Reason: "ya revisado otra vez", Until: "2027-06-01", Keys: []string{"file:z"}}, later)
	require.NoError(t, err)
	assert.True(t, updated)

	raw, _ := os.ReadFile(path)
	assert.Contains(t, string(raw), "# first one", "comments survive an update")
	assert.Contains(t, string(raw), "until: 2027-06-01")
	set, err := Load(path, later)
	require.NoError(t, err)
	require.Len(t, set.Entries(), 1, "updated, not duplicated")
	e := set.Entries()[0]
	assert.Equal(t, "ya revisado otra vez", e.Reason)
	assert.Equal(t, "2027-06-01", e.Until)
	assert.Equal(t, "Token de GitHub en docs/example.md", e.Title, "the title and keys stay")
	assert.Equal(t, []string{"gitleaks:abc:docs/example.md:github-pat:3"}, e.Keys)
}

func TestAdd_RefusesInvalidInputAndFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	bad := []Entry{
		{ID: "x", Title: "t", Reason: "r", Until: "2027-03-21", Keys: []string{"file:a"}},
		{ID: "pg-1a2b3c4d", Title: " ", Reason: "r", Until: "2027-03-21", Keys: []string{"file:a"}},
		{ID: "pg-1a2b3c4d", Title: "t", Reason: "a\nb", Until: "2027-03-21", Keys: []string{"file:a"}},
		{ID: "pg-1a2b3c4d", Title: "t", Reason: "r", Until: "2020-01-01", Keys: []string{"file:a"}},
		{ID: "pg-1a2b3c4d", Title: "t", Reason: "r", Until: "2027-03-21"},
		{ID: "pg-1a2b3c4d", Title: "t", Reason: "r", Until: "2027-03-21", Keys: []string{"nope"}},
	}
	for _, e := range bad {
		_, err := Add(path, e, now)
		assert.Error(t, err, "%+v", e)
	}
	assert.NoFileExists(t, path)

	broken := write(t, "accepted:\n  - id: nope\n")
	before, _ := os.ReadFile(broken)
	_, err := Add(broken, newEntry("pg-1a2b3c4d", "file:a"), now)
	require.Error(t, err, "an invalid file is never written over")
	after, _ := os.ReadFile(broken)
	assert.Equal(t, before, after)
}

func TestAdd_RefusesSymlinks(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "elsewhere.yml")
	require.NoError(t, os.WriteFile(target, []byte("untouched\n"), 0o644))
	link := filepath.Join(dir, FileName)
	symlink(t, target, link)

	_, err := Add(link, newEntry("pg-1a2b3c4d", "file:a"), now)
	require.Error(t, err)
	raw, _ := os.ReadFile(target)
	assert.Equal(t, "untouched\n", string(raw))
	info, err := os.Lstat(link)
	require.NoError(t, err)
	assert.NotZero(t, info.Mode()&os.ModeSymlink, "the link is still a link")

	dangling := filepath.Join(dir, "sub")
	require.NoError(t, os.Mkdir(dangling, 0o755))
	link2 := filepath.Join(dangling, FileName)
	symlink(t, filepath.Join(dir, "does-not-exist"), link2)
	_, err = Add(link2, newEntry("pg-1a2b3c4d", "file:a"), now)
	require.Error(t, err, "a dangling symlink is not a missing file")
	assert.NoFileExists(t, filepath.Join(dir, "does-not-exist"))
}

func TestAdd_LeavesNoTemporaryFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, FileName)
	_, err := Add(path, newEntry("pg-1a2b3c4d", "file:a"), now)
	require.NoError(t, err)
	_, err = Add(path, newEntry("pg-bbbbbbbb", "file:b"), now)
	require.NoError(t, err)
	names, _ := filepath.Glob(filepath.Join(dir, "*"))
	assert.Equal(t, []string{path}, names)
}

func TestAdd_KeepsTheFileMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no permission bits")
	}
	path := write(t, valid)
	require.NoError(t, os.Chmod(path, 0o600))
	_, err := Add(path, newEntry("pg-aaaaaaaa", "file:a"), now)
	require.NoError(t, err)
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

func TestLines(t *testing.T) {
	assert.Empty(t, AcceptedLine(0))
	assert.Equal(t, "3 hallazgo(s) aceptado(s) en .pipelineguard-accepted.yml.", AcceptedLine(3))
	assert.Empty(t, ExpiredLine(0))
	assert.Contains(t, ExpiredLine(2), "2 aceptación(es)")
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

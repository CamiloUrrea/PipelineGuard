package ignore

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMatch(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		path    string
		want    bool
	}{
		{"name at root", "secret.txt", "secret.txt", true},
		{"name at any depth", "secret.txt", "a/b/secret.txt", true},
		{"name is not a substring", "secret.txt", "a/my-secret.txt", false},
		{"star", "*.pem", "keys/server.pem", true},
		{"star does not cross slash", "a/*.go", "a/b/c.go", false},
		{"star within one level", "a/*.go", "a/c.go", true},
		{"question mark", "file?.txt", "file1.txt", true},
		{"question mark not slash", "a?b", "a/b", false},
		{"class", "file[0-9].txt", "file7.txt", true},
		{"class miss", "file[0-9].txt", "filex.txt", false},
		{"slash anchors", "docs/api", "x/docs/api", false},
		{"slash anchors match", "docs/api", "docs/api", true},
		{"leading slash anchors", "/docs", "docs/a.md", true},
		{"leading slash anchors miss", "/docs", "x/docs/a.md", false},
		{"leading dot slash anchors", "./docs", "docs/a.md", true},
		{"leading dot slash anchors miss", "./docs", "x/docs/a.md", false},
		{"directory ignores below", "testdata", "a/testdata/x/y.txt", true},
		{"trailing slash is a directory", "testdata/", "a/testdata/x.txt", true},
		{"trailing slash does not match a file", "testdata/", "testdata", false},
		{"trailing slash does not match a file deep", "testdata/", "a/testdata", false},
		{"anchored dir below", "a/b", "a/b/c/d.txt", true},
		{"anchored dir sibling", "a/b", "a/bc/d.txt", false},
		{"double star in the middle", "a/**/c.txt", "a/c.txt", true},
		{"double star many dirs", "a/**/c.txt", "a/x/y/c.txt", true},
		{"double star wrong end", "a/**/c.txt", "a/x/d.txt", false},
		{"leading double star", "**/c.txt", "c.txt", true},
		{"leading double star deep", "**/c.txt", "x/y/c.txt", true},
		{"trailing double star", "a/**", "a/x/y.txt", true},
		{"trailing double star not the dir itself", "a/**", "a", false},
		{"only double star", "**", "anything/at/all", true},
		{"double star is not a single star", "a/*/c", "a/c", false},
		{"backslash in path is normalized", "a/b", `a\b\c.txt`, true},
		{"leading dot slash in path", "a/b", "./a/b/c.txt", true},
		{"case sensitive", "README.md", "readme.md", false},
		{"escaped star", `a\*b`, "a*b", true},
		{"escaped star miss", `a\*b`, "axb", false},
		{"empty path", "a", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := New([]string{tt.pattern})
			require.NoError(t, err)
			assert.Equal(t, tt.want, m.Match(tt.path))
		})
	}
}

func TestMatch_AnyOfSeveralPatterns(t *testing.T) {
	m, err := New([]string{"vendor/", "*.log"})
	require.NoError(t, err)
	assert.True(t, m.Match("vendor/x/y.go"))
	assert.True(t, m.Match("a/b.log"))
	assert.False(t, m.Match("src/main.go"))
}

func TestZeroMatcherIgnoresNothing(t *testing.T) {
	assert.False(t, Matcher{}.Match("a.txt"))
	m, err := New(nil)
	require.NoError(t, err)
	assert.False(t, m.Match("a.txt"))
}

func TestNew_Errors(t *testing.T) {
	tests := []struct{ name, pattern string }{
		{"empty", ""},
		{"blank", "   "},
		{"negation", "!keep.txt"},
		{"unclosed class", "file[0-9.txt"},
		{"unclosed class in a dir", "a/[b/c"},
		{"only a slash", "/"},
		{"empty segment", "a//b"},
		{"dot dot", "../x"},
		{"dangling escape", `a\`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := New([]string{"ok.txt", tt.pattern})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "pattern")
		})
	}
}

func TestNew_ErrorNamesThePattern(t *testing.T) {
	_, err := New([]string{"!x"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), `"!x"`)
}

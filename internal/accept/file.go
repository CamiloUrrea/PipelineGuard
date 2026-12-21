package accept

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const header = "# Hallazgos aceptados. Los crea `pipelineguard accept`.\n"

var entryFields = []string{"id", "title", "reason", "until", "keys"}

// Load reads the file at path as of now. A missing file accepts nothing. A file
// that is not valid, or is a symlink, is an error that names the entry: a broken
// file must never be read as "nothing accepted" nor as "everything accepted".
func Load(path string, now time.Time) (*Set, error) {
	data, err := readFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &Set{now: now}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", FileName, err)
	}
	doc, err := parseDoc(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", FileName, err)
	}
	entries, _, err := entriesOf(doc)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", FileName, err)
	}
	set, err := newSet(entries, now)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", FileName, err)
	}
	return set, nil
}

// readFile reads a regular file without following a symlink.
func readFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("no es un archivo normal (los enlaces simbólicos no se siguen)")
	}
	if info.Size() > maxFileSize {
		return nil, fmt.Errorf("pesa más de 1 MiB")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	after, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(info, after) {
		return nil, fmt.Errorf("cambió mientras se leía")
	}
	return io.ReadAll(io.LimitReader(f, maxFileSize+1))
}

// parseDoc parses one YAML document. An empty file (or one with only comments)
// returns a zero Node.
func parseDoc(data []byte) (*yaml.Node, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return &yaml.Node{}, nil
		}
		return nil, fmt.Errorf("no es YAML válido: %w", err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("tiene más de un documento YAML")
	}
	return &doc, nil
}

// entriesOf validates the document and returns its entries, and the node of the
// accepted list (nil when there is none).
func entriesOf(doc *yaml.Node) ([]Entry, *yaml.Node, error) {
	if doc.Kind == 0 {
		return nil, nil, nil
	}
	root := doc.Content[0]
	if root.Kind == yaml.ScalarNode && root.Tag == "!!null" {
		return nil, nil, nil
	}
	if root.Kind != yaml.MappingNode {
		return nil, nil, fmt.Errorf("debe ser un mapa con la clave `accepted`")
	}
	var list *yaml.Node
	for i := 0; i+1 < len(root.Content); i += 2 {
		if key := root.Content[i].Value; key != "accepted" {
			return nil, nil, fmt.Errorf("línea %d: campo desconocido %q (solo existe `accepted`)", root.Content[i].Line, oneLine(key))
		}
		if list != nil {
			return nil, nil, fmt.Errorf("línea %d: `accepted` aparece dos veces", root.Content[i].Line)
		}
		list = root.Content[i+1]
	}
	if list == nil || (list.Kind == yaml.ScalarNode && list.Tag == "!!null") {
		return nil, list, nil
	}
	if list.Kind != yaml.SequenceNode {
		return nil, nil, fmt.Errorf("línea %d: `accepted` debe ser una lista", list.Line)
	}

	var entries []Entry
	seen := map[string]bool{}
	for n, item := range list.Content {
		e, err := entryOf(item)
		if err != nil {
			return nil, nil, fmt.Errorf("entrada %d%s: %w", n+1, idHint(item), err)
		}
		if seen[e.ID] {
			return nil, nil, fmt.Errorf("entrada %d (%s): el id está repetido", n+1, e.ID)
		}
		seen[e.ID] = true
		entries = append(entries, e)
	}
	return entries, list, nil
}

// idHint names an entry by its id when it has a readable one.
func idHint(item *yaml.Node) string {
	if item.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(item.Content); i += 2 {
			if item.Content[i].Value == "id" && item.Content[i+1].Kind == yaml.ScalarNode {
				return " (" + oneLine(item.Content[i+1].Value) + ")"
			}
		}
	}
	return ""
}

func scalar(n *yaml.Node) (string, bool) {
	return n.Value, n.Kind == yaml.ScalarNode && n.Tag != "!!null"
}

func entryOf(item *yaml.Node) (Entry, error) {
	if item.Kind != yaml.MappingNode {
		return Entry{}, fmt.Errorf("línea %d: debe ser un mapa con id, title, reason, until y keys", item.Line)
	}
	var e Entry
	seen := map[string]bool{}
	for i := 0; i+1 < len(item.Content); i += 2 {
		k, v := item.Content[i], item.Content[i+1]
		if !slices.Contains(entryFields, k.Value) {
			return Entry{}, fmt.Errorf("línea %d: campo desconocido %q", k.Line, oneLine(k.Value))
		}
		if seen[k.Value] {
			return Entry{}, fmt.Errorf("línea %d: el campo %q está repetido", k.Line, k.Value)
		}
		seen[k.Value] = true
		if k.Value == "keys" {
			if v.Kind != yaml.SequenceNode {
				return Entry{}, fmt.Errorf("línea %d: `keys` debe ser una lista", v.Line)
			}
			for _, kn := range v.Content {
				s, ok := scalar(kn)
				if !ok {
					return Entry{}, fmt.Errorf("línea %d: cada clave de `keys` debe ser texto", kn.Line)
				}
				e.Keys = append(e.Keys, s)
			}
			continue
		}
		s, ok := scalar(v)
		if !ok {
			return Entry{}, fmt.Errorf("línea %d: `%s` debe ser texto", v.Line, k.Value)
		}
		switch k.Value {
		case "id":
			e.ID = s
		case "title":
			e.Title = s
		case "reason":
			e.Reason = s
		case "until":
			e.Until = s
		}
	}

	for _, f := range entryFields {
		if !seen[f] {
			return Entry{}, fmt.Errorf("falta el campo `%s`", f)
		}
	}
	switch {
	case !idPattern.MatchString(e.ID):
		return Entry{}, fmt.Errorf("el id %q no tiene el formato pg-<hex>", oneLine(e.ID))
	case strings.TrimSpace(e.Title) == "":
		return Entry{}, fmt.Errorf("`title` está vacío")
	case strings.TrimSpace(e.Reason) == "":
		return Entry{}, fmt.Errorf("`reason` está vacío: explica por qué se acepta")
	case len(e.Keys) == 0:
		return Entry{}, fmt.Errorf("`keys` está vacío")
	}
	if _, err := ParseDate(e.Until, time.UTC); err != nil {
		return Entry{}, fmt.Errorf("`until`: %w", err)
	}
	for _, k := range e.Keys {
		if !validKey(k) {
			return Entry{}, fmt.Errorf("la clave %q no tiene un prefijo válido (gitleaks:, trivy:, file: o browser:)", oneLine(k))
		}
	}
	return e, nil
}

// Add records e in the file at path, keeping what is already there (other
// entries, comments). If an entry with the same ID has expired, its reason and
// date are updated instead of adding another; updated reports that. An entry
// with the same ID that is still valid is an error. The file is replaced
// atomically, and a symlink is refused.
func Add(path string, e Entry, now time.Time) (updated bool, err error) {
	if !idPattern.MatchString(e.ID) {
		return false, fmt.Errorf("id inválido %q", oneLine(e.ID))
	}
	if strings.TrimSpace(e.Title) == "" {
		return false, fmt.Errorf("el título no puede estar vacío")
	}
	if err := ValidateReason(e.Reason); err != nil {
		return false, err
	}
	if err := ValidateUntil(e.Until, now); err != nil {
		return false, err
	}
	if len(e.Keys) == 0 {
		return false, fmt.Errorf("no hay claves que aceptar")
	}
	for _, k := range e.Keys {
		if !validKey(k) {
			return false, fmt.Errorf("clave inválida %q", oneLine(k))
		}
	}

	var prefix string
	mode := os.FileMode(0o644)
	var doc *yaml.Node
	data, err := readFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		prefix = header
		doc = &yaml.Node{}
	case err != nil:
		return false, fmt.Errorf("%s: %w", FileName, err)
	default:
		if info, err := os.Lstat(path); err == nil {
			mode = info.Mode().Perm()
		}
		if doc, err = parseDoc(data); err != nil {
			return false, fmt.Errorf("%s: %w", FileName, err)
		}
		if _, _, err = entriesOf(doc); err != nil {
			return false, fmt.Errorf("%s: %w", FileName, err)
		}
		if doc.Kind == 0 {
			// Only comments: keep them above the new content.
			prefix = string(data)
			if prefix != "" && !strings.HasSuffix(prefix, "\n") {
				prefix += "\n"
			}
		}
	}

	if doc.Kind == 0 {
		doc.Kind = yaml.DocumentNode
		doc.Content = []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}
	}
	root := doc.Content[0]
	if root.Kind == yaml.ScalarNode { // `null` document
		*root = yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	}
	var list *yaml.Node
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == "accepted" {
			list = root.Content[i+1]
		}
	}
	if list == nil {
		list = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		root.Content = append(root.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "accepted"}, list)
	}
	if list.Kind == yaml.ScalarNode { // `accepted:` with nothing after it
		list.Kind, list.Tag, list.Value = yaml.SequenceNode, "!!seq", ""
	}
	if len(list.Content) == 0 {
		list.Style = 0
	}

	for _, item := range list.Content {
		old, err := entryOf(item)
		if err != nil || old.ID != e.ID {
			continue
		}
		end, err := expiresAt(old.Until, now.Location())
		if err != nil {
			return false, err
		}
		if now.Before(end) {
			return false, fmt.Errorf("%s ya está aceptado hasta %s", e.ID, old.Until)
		}
		setValue(item, "reason", e.Reason, yaml.DoubleQuotedStyle)
		setValue(item, "until", e.Until, 0)
		updated = true
	}
	if !updated {
		list.Content = append(list.Content, entryNode(e))
	}

	var buf bytes.Buffer
	buf.WriteString(prefix)
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return false, fmt.Errorf("no pude escribir el YAML: %w", err)
	}
	if err := enc.Close(); err != nil {
		return false, err
	}

	// Never write something that would not load back.
	if _, err := parseAndCheck(buf.Bytes()); err != nil {
		return false, fmt.Errorf("el resultado no sería válido (no se escribió nada): %w", err)
	}
	return updated, writeAtomic(path, buf.Bytes(), mode)
}

func parseAndCheck(data []byte) ([]Entry, error) {
	doc, err := parseDoc(data)
	if err != nil {
		return nil, err
	}
	entries, _, err := entriesOf(doc)
	return entries, err
}

// setValue replaces the value of a scalar field of an entry node.
func setValue(item *yaml.Node, field, value string, style yaml.Style) {
	for i := 0; i+1 < len(item.Content); i += 2 {
		if item.Content[i].Value == field {
			v := item.Content[i+1]
			v.Value, v.Style = value, style
			if field == "until" {
				v.Tag = "!!timestamp"
			} else {
				v.Tag = "!!str"
			}
		}
	}
}

func entryNode(e Entry) *yaml.Node {
	str := func(s string) *yaml.Node {
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s, Style: yaml.DoubleQuotedStyle}
	}
	key := func(s string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s} }
	keys := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	sorted := slices.Clone(e.Keys)
	slices.Sort(sorted)
	for _, k := range slices.Compact(sorted) {
		keys.Content = append(keys.Content, str(k))
	}
	return &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{
		key("id"), key(e.ID),
		key("title"), str(e.Title),
		key("reason"), str(e.Reason),
		key("until"), {Kind: yaml.ScalarNode, Tag: "!!timestamp", Value: e.Until},
		key("keys"), keys,
	}}
}

// writeAtomic writes data to a temporary file next to path and renames it over
// path. It refuses to replace a symlink or anything that is not a file.
func writeAtomic(path string, data []byte, mode os.FileMode) error {
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("%s no es un archivo normal: no lo reemplazo (los enlaces simbólicos no se siguen)", FileName)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".pipelineguard-accepted-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	cleanup := func() { _ = os.Remove(name) }
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	// Check again right before the swap: rename replaces a symlink, it does not
	// follow it, but a swapped-in directory would be a surprise.
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		cleanup()
		return fmt.Errorf("%s dejó de ser un archivo normal: no lo reemplazo", FileName)
	}
	if err := os.Rename(name, path); err != nil {
		cleanup()
		return err
	}
	return nil
}

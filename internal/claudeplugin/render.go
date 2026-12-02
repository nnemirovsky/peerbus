package claudeplugin

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"text/template"

	"github.com/nnemirovsky/peerbus/internal/framing"
)

// Paths of the rendered files under the repository root, in slash form.
const (
	UsageSkill    = "skills/peerbus/SKILL.md"
	AgentsSnippet = "docs/integrations/agents-snippet.md"
)

// The markers of the region of UsageSkill that holds the rules. Each is a
// whole line of the file.
const (
	RulesBegin = "<!-- peerbus:rules begin (rendered by go generate ./internal/claudeplugin from internal/framing; do not edit) -->"
	RulesEnd   = "<!-- peerbus:rules end -->"
)

//go:embed agents-snippet.md.tmpl
var templates embed.FS

// snippet is the template of AgentsSnippet. It is embedded, so it parses or
// the build's tests fail.
var snippet = template.Must(template.ParseFS(templates, "agents-snippet.md.tmpl"))

// target is a generated file: its path under the root in slash form, and the
// function that makes its new bytes from its current bytes (nil when the file
// does not exist yet).
type target struct {
	path   string
	render func(current []byte) ([]byte, error)
}

// targets are the generated files. The usage skill is rendered in place
// between its markers, so it must exist; the snippet is rendered whole.
var targets = []target{{UsageSkill, renderSkill}, {AgentsSnippet, renderSnippet}}

// renderSkill renders the rules region of the usage skill.
func renderSkill(current []byte) ([]byte, error) {
	if current == nil {
		return nil, errors.New("the file does not exist: it holds the rules markers")
	}
	return renderRegion(current, rulesRegion())
}

// renderSnippet renders the agents snippet from its template.
func renderSnippet([]byte) ([]byte, error) {
	var b bytes.Buffer
	data := struct {
		Preamble string
		Rules    []string
	}{framing.Preamble, framing.Rules()}
	if err := snippet.Execute(&b, data); err != nil {
		return nil, fmt.Errorf("render the snippet: %w", err)
	}
	return b.Bytes(), nil
}

// rulesRegion is the text between the markers: the preamble, then one bullet
// per rule.
func rulesRegion() string {
	var b strings.Builder
	b.WriteString(framing.Preamble + "\n\n")
	for _, r := range framing.Rules() {
		b.WriteString("- " + r + "\n")
	}
	return b.String()
}

// renderRegion replaces what is between the RulesBegin and RulesEnd lines of
// current with body, and leaves every other byte alone. A file with either
// marker missing or repeated, or with the end before the begin, is an error.
func renderRegion(current []byte, body string) ([]byte, error) {
	lines := strings.SplitAfter(string(current), "\n")
	begin, end := -1, -1
	for i, l := range lines {
		switch strings.TrimRight(l, "\r\n") {
		case RulesBegin:
			if begin >= 0 {
				return nil, errors.New("the rules begin marker appears twice")
			}
			begin = i
		case RulesEnd:
			if end >= 0 {
				return nil, errors.New("the rules end marker appears twice")
			}
			end = i
		}
	}
	switch {
	case begin < 0:
		return nil, errors.New("the rules begin marker is missing")
	case end < 0:
		return nil, errors.New("the rules end marker is missing")
	case end < begin:
		return nil, errors.New("the rules end marker comes before the begin marker")
	}
	var out strings.Builder
	out.WriteString(strings.Join(lines[:begin+1], ""))
	out.WriteString(body)
	out.WriteString(strings.Join(lines[end:], ""))
	return []byte(out.String()), nil
}

// readCurrent reads the current bytes of t under root (nil when the file does
// not exist) and renders its new bytes.
func readCurrent(root string, t target) ([]byte, []byte, error) {
	cur, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(t.path)))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, nil, fmt.Errorf("read %s: %w", t.path, err)
	}
	want, err := t.render(cur)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", t.path, err)
	}
	return cur, want, nil
}

// Write renders every target under root and writes those whose bytes
// changed. It returns the paths it wrote.
func Write(root string) ([]string, error) {
	var wrote []string
	for _, t := range targets {
		cur, want, err := readCurrent(root, t)
		if err != nil {
			return wrote, err
		}
		if bytes.Equal(cur, want) && cur != nil {
			continue
		}
		path := filepath.Join(root, filepath.FromSlash(t.path))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return wrote, fmt.Errorf("create the directory of %s: %w", t.path, err)
		}
		if err := os.WriteFile(path, want, 0o644); err != nil {
			return wrote, fmt.Errorf("write %s: %w", t.path, err)
		}
		wrote = append(wrote, t.path)
	}
	return wrote, nil
}

// check lists the generated files under root that differ from what Write
// would make now.
func check(root string) ([]string, error) {
	var stale []string
	for _, t := range targets {
		cur, want, err := readCurrent(root, t)
		if err != nil {
			return stale, err
		}
		if cur == nil || !bytes.Equal(cur, want) {
			stale = append(stale, t.path)
		}
	}
	return stale, nil
}

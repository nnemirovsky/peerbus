package claudeplugin

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Paths of the manifests under the repository root, in slash form.
const (
	PluginManifest      = ".claude-plugin/plugin.json"
	MarketplaceManifest = ".claude-plugin/marketplace.json"
	MCPConfig           = ".claude-plugin/mcp.json"
)

// PluginName and Repo name the plugin and the repository its marketplace
// entry must fetch.
const (
	PluginName = "peerbus"
	Repo       = "nnemirovsky/peerbus"
)

var (
	versionLine = regexp.MustCompile(`(?m)^  "version": "([^"]*)",$`)
	nameLine    = regexp.MustCompile(`(?m)^  "name": "([^"]*)",$`)
	semver      = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
)

// Source is the source of a marketplace entry.
type Source struct {
	Source string `json:"source"`
	Repo   string `json:"repo"`
	Ref    string `json:"ref"`
}

// Manifests holds what the release check needs of the two manifests.
type Manifests struct {
	// Name is the name of plugin.json.
	Name string
	// Version is the version of plugin.json, as the launcher's sed reads it.
	Version string
	// Source is the source of the marketplace entry named PluginName.
	Source Source
}

type pluginJSON struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type marketplaceJSON struct {
	Version *json.RawMessage `json:"version"`
	Plugins []struct {
		Name   string          `json:"name"`
		Source json.RawMessage `json:"source"`
	} `json:"plugins"`
}

// ReadManifests reads plugin.json and marketplace.json under root. The
// version and the name must be a line of the exact shape the launcher's sed
// reads, and must equal the JSON value. The marketplace has no top-level
// version and exactly one entry named PluginName with a source object; a
// string source (a path) is reported as an error by CheckTag, not here.
func ReadManifests(root string) (Manifests, error) {
	var m Manifests
	raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(PluginManifest)))
	if err != nil {
		return m, fmt.Errorf("read plugin manifest: %w", err)
	}
	var p pluginJSON
	if err := json.Unmarshal(raw, &p); err != nil {
		return m, fmt.Errorf("parse %s: %w", PluginManifest, err)
	}
	sedVersion, err := onlyLine(raw, versionLine, "version")
	if err != nil {
		return m, err
	}
	sedName, err := onlyLine(raw, nameLine, "name")
	if err != nil {
		return m, err
	}
	if sedVersion != p.Version {
		return m, fmt.Errorf("%s: the version line %q is not the JSON version %q", PluginManifest, sedVersion, p.Version)
	}
	if sedName != p.Name {
		return m, fmt.Errorf("%s: the name line %q is not the JSON name %q", PluginManifest, sedName, p.Name)
	}
	if !semver.MatchString(p.Version) {
		return m, fmt.Errorf("%s: version %q is not MAJOR.MINOR.PATCH", PluginManifest, p.Version)
	}
	m.Name, m.Version = p.Name, p.Version

	raw, err = os.ReadFile(filepath.Join(root, filepath.FromSlash(MarketplaceManifest)))
	if err != nil {
		return m, fmt.Errorf("read marketplace manifest: %w", err)
	}
	var mk marketplaceJSON
	if err := json.Unmarshal(raw, &mk); err != nil {
		return m, fmt.Errorf("parse %s: %w", MarketplaceManifest, err)
	}
	if mk.Version != nil {
		return m, fmt.Errorf("%s: no top-level version: plugin.json holds the only copy", MarketplaceManifest)
	}
	var entries []json.RawMessage
	for _, e := range mk.Plugins {
		if e.Name == PluginName {
			entries = append(entries, e.Source)
		}
	}
	if len(entries) != 1 {
		return m, fmt.Errorf("%s: want exactly one entry named %q, found %d", MarketplaceManifest, PluginName, len(entries))
	}
	if err := json.Unmarshal(entries[0], &m.Source); err != nil {
		return m, fmt.Errorf("%s: the source of %q is not a source object (a path source would fetch no tag): %w", MarketplaceManifest, PluginName, err)
	}
	return m, nil
}

func onlyLine(raw []byte, re *regexp.Regexp, what string) (string, error) {
	all := re.FindAllSubmatch(raw, -1)
	if len(all) != 1 {
		return "", fmt.Errorf("%s: want exactly one %s line of the shape the launcher reads, found %d", PluginManifest, what, len(all))
	}
	return string(all[0][1]), nil
}

// CheckTag checks a release tag against the manifests under root: the tag is
// "v" plus the plugin.json version, the marketplace entry is the github
// source of Repo with a ref equal to the tag, and no generated file is stale.
func CheckTag(root, tag string) error {
	m, err := ReadManifests(root)
	if err != nil {
		return err
	}
	want := "v" + m.Version
	var problems []string
	if tag != want {
		problems = append(problems, fmt.Sprintf("tag %q is not %q (v + the %s version)", tag, want, PluginManifest))
	}
	if m.Source.Source != "github" {
		problems = append(problems, fmt.Sprintf("the marketplace source is %q, want the github source", m.Source.Source))
	}
	if m.Source.Repo != Repo {
		problems = append(problems, fmt.Sprintf("the marketplace repo is %q, want %q", m.Source.Repo, Repo))
	}
	if m.Source.Ref != want {
		problems = append(problems, fmt.Sprintf("the marketplace ref is %q, want %q", m.Source.Ref, want))
	}
	stale, err := Check(root)
	if err != nil {
		return err
	}
	if len(stale) > 0 {
		problems = append(problems, fmt.Sprintf("generated files are stale (run go generate ./internal/claudeplugin): %s", strings.Join(stale, ", ")))
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

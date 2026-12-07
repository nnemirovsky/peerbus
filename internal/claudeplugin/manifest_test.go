package claudeplugin

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const repoRoot = "../.."

func fixture(t *testing.T, plugin, marketplace string) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, ".claude-plugin")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "plugin.json"), []byte(plugin), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "marketplace.json"), []byte(marketplace), 0o644); err != nil {
		t.Fatal(err)
	}
	seedRendered(t, root)
	return root
}

// seedRendered writes a skill with the rules markers under root and renders
// the generated files, so a fixture has nothing stale.
func seedRendered(t *testing.T, root string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(UsageSkill))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("# skill\n"+RulesBegin+"\n"+RulesEnd+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Write(root); err != nil {
		t.Fatal(err)
	}
}

func pluginDoc(version string) string {
	return "{\n  \"name\": \"peerbus\",\n  \"version\": \"" + version + "\",\n  \"license\": \"MIT\"\n}\n"
}

func marketDoc(source string) string {
	return `{"name":"peerbus","plugins":[{"name":"peerbus","source":` + source + `}]}`
}

func githubSource(repository, ref string) string {
	return `{"source":"github","repo":"` + repository + `","ref":"` + ref + `"}`
}

func TestManifestsAgree(t *testing.T) {
	m, err := ReadManifests(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	if m.Name != pluginName {
		t.Errorf("name = %q", m.Name)
	}
	if m.Source.Source != "github" || m.Source.Repo != repo || m.Source.Ref != "v"+m.Version {
		t.Errorf("source = %+v, version %s", m.Source, m.Version)
	}
	if err := CheckTag(repoRoot, "v"+m.Version); err != nil {
		t.Error(err)
	}
	// The launcher's sed patterns match exactly one line and yield the JSON
	// values.
	raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(PluginManifest)))
	if err != nil {
		t.Fatal(err)
	}
	var p struct{ Name, Version string }
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	if got, err := onlyLine(raw, versionLine, "version"); err != nil || got != p.Version {
		t.Errorf("version line = %q, %v; JSON %q", got, err, p.Version)
	}
	if got, err := onlyLine(raw, nameLine, "name"); err != nil || got != p.Name {
		t.Errorf("name line = %q, %v; JSON %q", got, err, p.Name)
	}
	var mk map[string]json.RawMessage
	mraw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(MarketplaceManifest)))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(mraw, &mk); err != nil {
		t.Fatal(err)
	}
	if _, ok := mk["version"]; ok {
		t.Error("marketplace.json has a top-level version")
	}
}

func TestReadManifestsRefuses(t *testing.T) {
	good := githubSource(repo, "v1.2.3")
	cases := []struct {
		name, plugin, market, want string
	}{
		{"not semver", pluginDoc("1.2"), marketDoc(good), "MAJOR.MINOR.PATCH"},
		{"version not on its own line", `{"name": "peerbus", "version": "1.2.3"}`, marketDoc(good), "version line"},
		{"two version lines", "{\n  \"name\": \"peerbus\",\n  \"version\": \"1.2.3\",\n  \"version\": \"1.2.3\",\n  \"x\": 1\n}\n", marketDoc(good), "found 2"},
		{"no name line", "{\n  \"version\": \"1.2.3\",\n  \"name\": \"peerbus\"\n}\n", marketDoc(good), "name line"},
		{"top-level version", pluginDoc("1.2.3"), `{"version":"1.2.3","plugins":[{"name":"peerbus","source":` + good + `}]}`, "top-level version"},
		{"no entry", pluginDoc("1.2.3"), `{"plugins":[]}`, "exactly one entry"},
		{"two entries", pluginDoc("1.2.3"), `{"plugins":[{"name":"peerbus","source":` + good + `},{"name":"peerbus","source":` + good + `}]}`, "exactly one entry"},
		{"bad json", pluginDoc("1.2.3"), `{`, "parse"},
		{
			"a version line that is not the JSON version", "{\n  \"name\": \"peerbus\",\n  \"version\": \"1.2.3\",\n  \"version\": \"1.2.4\"\n}\n",
			marketDoc(good), `the version line "1.2.3" is not the JSON version "1.2.4"`,
		},
		{
			"a name line that is not the JSON name", "{\n  \"name\": \"peerbus\",\n  \"version\": \"1.2.3\",\n  \"name\": \"other\"\n}\n",
			marketDoc(good), `the name line "peerbus" is not the JSON name "other"`,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := ReadManifests(fixture(t, c.plugin, c.market))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want one holding %q", err, c.want)
			}
		})
	}
	if _, err := ReadManifests(t.TempDir()); err == nil || !strings.Contains(err.Error(), "read plugin manifest") {
		t.Errorf("missing manifests: err = %v", err)
	}
	// a good plugin.json and no marketplace.json
	root := fixture(t, pluginDoc("1.2.3"), marketDoc(good))
	if err := os.Remove(filepath.Join(root, ".claude-plugin", "marketplace.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadManifests(root); err == nil || !strings.Contains(err.Error(), "read marketplace manifest") {
		t.Errorf("missing marketplace.json: err = %v", err)
	}
}

func TestCheckTag(t *testing.T) {
	cases := []struct {
		name, tag, source, want string
	}{
		{"right tag", "v1.2.3", githubSource(repo, "v1.2.3"), ""},
		{"wrong tag", "v1.2.4", githubSource(repo, "v1.2.3"), `tag "v1.2.4"`},
		{"tag without v", "1.2.3", githubSource(repo, "v1.2.3"), `tag "1.2.3"`},
		{"ref differs", "v1.2.3", githubSource(repo, "v1.2.2"), "marketplace ref"},
		{"ref without v", "v1.2.3", githubSource(repo, "1.2.3"), "marketplace ref"},
		{"other repo", "v1.2.3", githubSource("example-org/peerbus", "v1.2.3"), "marketplace repo"},
		{"other source kind", "v1.2.3", `{"source":"url","repo":"` + repo + `","ref":"v1.2.3"}`, "github source"},
		{"path source", "v1.2.3", `"./"`, "not a source object"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := CheckTag(fixture(t, pluginDoc("1.2.3"), marketDoc(c.source)), c.tag)
			switch {
			case c.want == "" && err != nil:
				t.Fatal(err)
			case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
				t.Fatalf("err = %v, want one holding %q", err, c.want)
			}
		})
	}
}

func TestMCPConfig(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(mcpConfig)))
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		MCPServers map[string]map[string]json.RawMessage `json:"mcpServers"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.MCPServers) != 1 {
		t.Fatalf("servers = %d, want 1", len(cfg.MCPServers))
	}
	srv, ok := cfg.MCPServers["peerbus"]
	if !ok {
		t.Fatal("no server keyed peerbus")
	}
	if _, ok := srv["env"]; ok {
		t.Error("the server has an env block")
	}
	if string(srv["command"]) != `"sh"` {
		t.Errorf("command = %s", srv["command"])
	}
	want := `["${CLAUDE_PLUGIN_ROOT}/scripts/peerbus","adapter","--adapter=cc"]`
	var args []string
	if err := json.Unmarshal(srv["args"], &args); err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(args)
	if string(got) != want {
		t.Errorf("args = %s, want %s", got, want)
	}
	if strings.Contains(string(raw), "PEERBUS_PUSH") {
		t.Error("mcp.json names PEERBUS_PUSH")
	}
}

func TestGitattributesKeepsPluginFilesLF(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot, ".gitattributes"))
	if err != nil {
		t.Fatal(err)
	}
	// a windows checkout gives .gitattributes itself CRLF line ends
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	for _, rule := range []string{
		"scripts/* text eol=lf",
		"skills/** text eol=lf",
		".claude-plugin/* text eol=lf",
		"docs/integrations/agents-snippet.md text eol=lf",
		"internal/claudeplugin/*.tmpl text eol=lf",
	} {
		if !strings.Contains(text, rule+"\n") {
			t.Errorf(".gitattributes lacks %q", rule)
		}
	}
}

func TestCheckTagStaleFile(t *testing.T) {
	root := fixture(t, pluginDoc("1.2.3"), marketDoc(githubSource(repo, "v1.2.3")))
	if err := CheckTag(root, "v1.2.3"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(AgentsSnippet)), []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := CheckTag(root, "v1.2.3")
	if err == nil || !strings.Contains(err.Error(), "run go generate ./internal/claudeplugin") || !strings.Contains(err.Error(), AgentsSnippet) {
		t.Fatalf("err = %v, want the stale snippet named", err)
	}
}

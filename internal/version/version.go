// Package version exposes the peerbus build version and the launch variables
// that the CLI and the cc adapter both read: those the plugin's launcher sets
// (read through Plugin) and the server name the channel flag names.
package version

import "strings"

// Dev is the version of a build that nobody stamped: `go build`, `go install`
// of a module version and the e2e suite's binary.
const Dev = "0.0.0-dev"

// EnvPluginVersion names the variable the plugin's launcher sets to the
// version in plugin.json before it starts the binary.
const EnvPluginVersion = "PEERBUS_PLUGIN_VERSION"

// EnvPluginID names the variable the plugin's launcher sets to the plugin's
// own id, <plugin>@<marketplace>, the name a channel entry gives it
// (plugin:<plugin>@<marketplace>). The launcher derives it from the paths
// Claude Code starts the plugin with and leaves it unset when they do not
// tell; the cc adapter then keeps push off under the plugin.
const EnvPluginID = "PEERBUS_PLUGIN_ID"

// EnvServerName names the variable that tells the cc adapter the name the
// user gave its server in .mcp.json (or another host's config), which the
// channel flag names. Default DefaultServerName.
const EnvServerName = "PEERBUS_SERVER_NAME"

// DefaultServerName is the name of the server in the documented .mcp.json
// and in the config `peerbus mcp-config` prints.
const DefaultServerName = "peerbus"

// Version is the current peerbus version. Bumped on release; may be
// overridden at build time via -ldflags "-X .../internal/version.Version=...".
var Version = Dev

// String returns the human-readable version string.
func String() string {
	return "peerbus " + Version
}

// Plugin reads the plugin's variables through getenv: the version of the
// plugin whose launcher started this binary and the plugin's id, each with
// the spaces around it trimmed. A blank value is an unset one, so pluginVersion
// is empty when no launcher started the binary. The id is returned as it is
// set; whether it is a valid one is the reader's business.
func Plugin(getenv func(string) string) (pluginVersion, id string) {
	return strings.TrimSpace(getenv(EnvPluginVersion)), strings.TrimSpace(getenv(EnvPluginID))
}

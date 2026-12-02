// Package version exposes the peerbus build version.
package version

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

// Version is the current peerbus version. Bumped on release; may be
// overridden at build time via -ldflags "-X .../internal/version.Version=...".
var Version = Dev

// IsDev reports whether v is the version of an unstamped build.
func IsDev(v string) bool { return v == Dev }

// String returns the human-readable version string.
func String() string {
	return "peerbus " + Version
}

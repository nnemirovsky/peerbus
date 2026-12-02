// Package version exposes the peerbus build version.
package version

// Dev is the version of a build that nobody stamped: `go build`, `go install`
// of a module version and the e2e suite's binary.
const Dev = "0.0.0-dev"

// EnvPluginVersion names the variable the plugin's launcher sets to the
// version in plugin.json before it starts the binary.
const EnvPluginVersion = "PEERBUS_PLUGIN_VERSION"

// Version is the current peerbus version. Bumped on release; may be
// overridden at build time via -ldflags "-X .../internal/version.Version=...".
var Version = Dev

// IsDev reports whether v is the version of an unstamped build.
func IsDev(v string) bool { return v == Dev }

// String returns the human-readable version string.
func String() string {
	return "peerbus " + Version
}

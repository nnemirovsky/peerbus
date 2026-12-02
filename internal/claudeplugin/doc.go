// Package claudeplugin reads the Claude Code plugin manifests of this
// repository, renders the files generated from internal/framing, and checks
// both against a release tag. It is named claudeplugin so it does not shadow
// the standard library package plugin.
package claudeplugin

//go:generate go run ./gen -root ../..

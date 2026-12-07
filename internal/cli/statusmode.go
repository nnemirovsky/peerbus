package cli

import "github.com/nnemirovsky/peerbus/internal/wire"

// The values of statusReport.Mode.
const (
	modeSetupNeeded       = "setup-needed"
	modeBrokerUnreachable = "broker-unreachable"
	modeBrokerIncompat    = "broker-incompatible"
	modeNoSession         = "no-session"
	modeWebhook           = "webhook"
	modeCCPush            = "cc-push"
	modeCCDrain           = "cc-drain"
	modeFollow            = "follow"
	modePull              = "pull"
)

// modeOf says how the session of a report receives messages, or what stops
// it. The first matching row wins. "Plugin" means the report's plugin state is
// not none. The CLI cannot see the adapter, so cc-push and cc-drain describe
// the broker's view: an attached stream, or none.
func modeOf(rep statusReport) string {
	switch {
	case rep.Broker.URL == "" || rep.Identity.TokenFrom == "":
		return modeSetupNeeded
	case !rep.Broker.Reachable:
		return modeBrokerUnreachable
	case rep.Broker.Incompatible:
		return modeBrokerIncompat
	case rep.Identity.Refused:
		return modeSetupNeeded
	case rep.Identity.CheckFailed, rep.Session.LookupFailed:
		return modeBrokerUnreachable
	case !rep.Identity.LoggedIn:
		return modeSetupNeeded
	case rep.Session.Name == "" || !rep.Session.Exists:
		return modeNoSession
	case rep.Session.Sink == wire.SinkWebhook:
		return modeWebhook
	}
	plugin := rep.Versions.Plugin.State != versionNone
	switch {
	case plugin && rep.Session.Sink == wire.SinkStream:
		return modeCCPush
	case plugin:
		return modeCCDrain
	case rep.Session.Sink == wire.SinkStream:
		return modeFollow
	}
	return modePull
}

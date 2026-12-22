package identity

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

const upstreamSecret = "refresh-token-value-for-the-test"

func secretIdentity() Identity {
	return Identity{
		Login: "alice", Provider: "oidc", Subject: "https://idp.example#1", Via: ViaUser,
		Upstream: &Upstream{RefreshToken: upstreamSecret},
	}
}

func TestUpstream_NeverPrintsTheToken(t *testing.T) {
	id := secretIdentity()
	var text, jsonOut bytes.Buffer
	slog.New(slog.NewTextHandler(&text, nil)).Info("login", "id", id, "up", id.Upstream, "upv", *id.Upstream)
	slog.New(slog.NewJSONHandler(&jsonOut, nil)).Info("login", "id", id, "up", id.Upstream, "upv", *id.Upstream)

	outputs := map[string]string{
		"%v": fmt.Sprintf("%v", id), "%+v": fmt.Sprintf("%+v", id), "%#v": fmt.Sprintf("%#v", id),
		"%s": fmt.Sprintf("%s", id.Upstream), "%d": fmt.Sprintf("%d", id.Upstream),
		"%q": fmt.Sprintf("%q", *id.Upstream), "%x": fmt.Sprintf("%x", id.Upstream),
		"%v upstream": fmt.Sprintf("%v", id.Upstream), "%+v upstream": fmt.Sprintf("%+v", *id.Upstream),
		"%#v upstream": fmt.Sprintf("%#v", id.Upstream), "%s upstream": fmt.Sprintf("%s", *id.Upstream),
		"Sprint": fmt.Sprint(id, id.Upstream), "slog text": text.String(), "slog json": jsonOut.String(),
		"%v slice": fmt.Sprintf("%v", []Identity{id}), "%+v map": fmt.Sprintf("%+v", map[string]Identity{"a": id}),
	}
	for name, out := range outputs {
		if strings.Contains(out, upstreamSecret) {
			t.Errorf("%s shows the token: %s", name, out)
		}
	}
	for _, name := range []string{"%v upstream", "%#v upstream", "%s upstream", "slog text"} {
		if !strings.Contains(outputs[name], "[redacted]") {
			t.Errorf("%s = %q, want [redacted]", name, outputs[name])
		}
	}
}

func TestUpstream_DoesNotMarshal(t *testing.T) {
	id := secretIdentity()
	for name, v := range map[string]any{"identity": id, "pointer": &id, "upstream": id.Upstream, "value": *id.Upstream} {
		out, err := json.Marshal(v)
		if err == nil {
			t.Errorf("%s marshalled: %s", name, out)
		}
		if err != nil && strings.Contains(err.Error(), upstreamSecret) {
			t.Errorf("%s: the error shows the token", name)
		}
	}
	// An identity without an upstream marshals as before.
	if _, err := json.Marshal(Identity{Login: "alice"}); err != nil {
		t.Errorf("Marshal without upstream: %v", err)
	}
}

// bothFlows is a provider with both flows whose switches the test sets.
type bothFlows struct {
	Provider
	device, code bool
}

func (b *bothFlows) DeviceEnabled() bool { return b.device }
func (b *bothFlows) CodeEnabled() bool   { return b.code }
func (b *bothFlows) Start(context.Context) (DeviceStart, error) {
	return DeviceStart{}, nil
}

func (b *bothFlows) Poll(context.Context, string) (Identity, bool, error) {
	return Identity{}, false, nil
}
func (b *bothFlows) AuthURL(CodeRequest) string { return "" }
func (b *bothFlows) Exchange(context.Context, CodeExchange) (Identity, error) {
	return Identity{}, nil
}

// plainDevice has a device flow and no Enabled method.
type plainDevice struct{ Provider }

func (plainDevice) Start(context.Context) (DeviceStart, error) { return DeviceStart{}, nil }
func (plainDevice) Poll(context.Context, string) (Identity, bool, error) {
	return Identity{}, false, nil
}

func TestFlowOf(t *testing.T) {
	static := NewStatic(nil)
	tests := []struct {
		name       string
		p          Provider
		wantDevice bool
		wantCode   bool
	}{
		{"static has neither", static, false, false},
		{"a device flow with no switch is on", plainDevice{static}, true, false},
		{"both on", &bothFlows{Provider: static, device: true, code: true}, true, true},
		{"device off", &bothFlows{Provider: static, code: true}, false, true},
		{"code off", &bothFlows{Provider: static, device: true}, true, false},
		{"both off", &bothFlows{Provider: static}, false, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, ok := DeviceFlowOf(tc.p); ok != tc.wantDevice {
				t.Errorf("DeviceFlowOf = %v, want %v", ok, tc.wantDevice)
			}
			if _, ok := CodeFlowOf(tc.p); ok != tc.wantCode {
				t.Errorf("CodeFlowOf = %v, want %v", ok, tc.wantCode)
			}
		})
	}
}

func TestViaHelpers(t *testing.T) {
	if g, ok := GroupOf(ViaGroup("Eng Team")); !ok || g != "Eng Team" {
		t.Errorf("GroupOf = %q, %v", g, ok)
	}
	if d, ok := DomainOf(ViaDomain("example.org")); !ok || d != "example.org" {
		t.Errorf("DomainOf = %q, %v", d, ok)
	}
	for _, via := range []string{"", "user", "group:", "org:x", "domain:", "Group:x"} {
		if _, ok := GroupOf(via); ok {
			t.Errorf("GroupOf(%q) ok", via)
		}
		if _, ok := DomainOf(via); ok {
			t.Errorf("DomainOf(%q) ok", via)
		}
	}
	if _, ok := OrgOf(ViaGroup("x")); ok {
		t.Error("OrgOf accepts a group via")
	}
}

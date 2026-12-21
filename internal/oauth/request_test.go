package oauth

import (
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

func TestValidClientName(t *testing.T) {
	cases := []struct {
		name, in string
		ok       bool
	}{
		{"plain", "Claude Code", true},
		{"100 characters", strings.Repeat("a", 100), true},
		{"101 characters", strings.Repeat("a", 101), false},
		{"100 multi-byte characters", strings.Repeat("я", 100), true},
		{"101 multi-byte characters", strings.Repeat("я", 101), false},
		{"empty", "", false},
		{"only spaces", "   ", false},
		{"a non-Latin name", "Клиент 日本語 عميل", true},
		{"an emoji", "client \U0001F600", true},
		{"a newline", "a\nb", false},
		{"a carriage return", "a\rb", false},
		{"a tab", "a\tb", false},
		{"NUL", "a\x00b", false},
		{"DEL", "a\x7fb", false},
		{"U+0085", "a\u0085b", false},
		{"U+2028", "a\u2028b", false},
		{"U+2029", "a\u2029b", false},
		{"U+202E", "a\u202eb", false},
		{"U+202A", "a\u202ab", false},
		{"U+2066", "a\u2066b", false},
		{"U+2069", "a\u2069b", false},
		{"U+200E", "a\u200eb", false},
		{"U+200F", "a\u200fb", false},
		{"U+061C", "a\u061cb", false},
		{"U+FEFF", "a\ufeffb", false},
		{"U+200B", "a\u200bb", false},
		{"a zero-width joiner", "a\u200db", false},
		{"invalid UTF-8", "a\xffb", false},
	}
	for _, c := range cases {
		if got := ValidClientName(c.in); got != c.ok {
			t.Errorf("%s: ValidClientName = %v, want %v", c.name, got, c.ok)
		}
	}
}

func TestValidScope(t *testing.T) {
	for s, ok := range map[string]bool{
		"bus": true, "bus offline_access": true, "a b c": true, "files:read": true, "a!b#c~": true,
		"": false, " ": false, " bus": false, "bus ": false, "bus  x": false, "a\tb": false, "a\nb": false,
		`a"b`: false, `a\b`: false, "é": false, "a\x7f": false, strings.Repeat("a", MaxScopeBytes): true, strings.Repeat("a", MaxScopeBytes+1): false,
	} {
		if got := ValidScope(s); got != ok {
			t.Errorf("ValidScope(%q) = %v, want %v", s, got, ok)
		}
	}
}

func TestParseRegistration(t *testing.T) {
	const ok = `"redirect_uris":["http://localhost:53682/callback"]`
	type want struct {
		code string
		reg  Registration
	}
	cases := []struct {
		name, body string
		want       want
	}{
		{"minimal", `{` + ok + `}`, want{reg: Registration{
			RedirectURIs: []string{"http://localhost:53682/callback"}, GrantTypes: []string{"authorization_code", "refresh_token"},
		}}},
		{
			"everything", `{` + ok + `,"client_name":"Claude Code","grant_types":["refresh_token","authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"private_key_jwt","application_type":"native","scope":"bus","client_uri":"https://x.example","logo_uri":"https://x.example/l.png","contacts":["a@x.example"]}`,
			want{reg: Registration{
				RedirectURIs: []string{"http://localhost:53682/callback"}, ClientName: "Claude Code",
				GrantTypes: []string{"refresh_token", "authorization_code"}, ApplicationType: "native",
			}},
		},
		{"nulls are absent", `{` + ok + `,"client_name":null,"grant_types":null,"application_type":null}`, want{reg: Registration{
			RedirectURIs: []string{"http://localhost:53682/callback"}, GrantTypes: []string{"authorization_code", "refresh_token"},
		}}},
		{"a non-Latin name", `{` + ok + `,"client_name":"Клиент"}`, want{reg: Registration{
			RedirectURIs: []string{"http://localhost:53682/callback"}, ClientName: "Клиент", GrantTypes: []string{"authorization_code", "refresh_token"},
		}}},
		{"an empty scope", `{` + ok + `,"scope":""}`, want{reg: Registration{
			RedirectURIs: []string{"http://localhost:53682/callback"}, GrantTypes: []string{"authorization_code", "refresh_token"},
		}}},
		{"not JSON", `redirect_uris`, want{code: CodeInvalidClientMetadata}},
		{"an array", `[]`, want{code: CodeInvalidClientMetadata}},
		{"null", `null`, want{code: CodeInvalidClientMetadata}},
		{"a string", `"x"`, want{code: CodeInvalidClientMetadata}},
		{"empty", ``, want{code: CodeInvalidClientMetadata}},
		{"too large", `{` + ok + `,"x":"` + strings.Repeat("a", MaxRegistrationBytes) + `"}`, want{code: CodeInvalidClientMetadata}},
		{"no redirect_uris", `{"client_name":"x"}`, want{code: CodeInvalidRedirectURI}},
		{"null redirect_uris", `{"redirect_uris":null}`, want{code: CodeInvalidRedirectURI}},
		{"empty redirect_uris", `{"redirect_uris":[]}`, want{code: CodeInvalidRedirectURI}},
		{"redirect_uris a string", `{"redirect_uris":"https://x.example/cb"}`, want{code: CodeInvalidRedirectURI}},
		{"redirect_uris with a number", `{"redirect_uris":[1]}`, want{code: CodeInvalidRedirectURI}},
		{"javascript redirect", `{"redirect_uris":["javascript:alert(1)"]}`, want{code: CodeInvalidRedirectURI}},
		{"http non-loopback redirect", `{"redirect_uris":["http://x.example/cb"]}`, want{code: CodeInvalidRedirectURI}},
		{"name with U+202E", `{` + ok + `,"client_name":"a` + "\u202e" + `b"}`, want{code: CodeInvalidClientMetadata}},
		{"name with an escaped newline", `{` + ok + `,"client_name":"a\nb"}`, want{code: CodeInvalidClientMetadata}},
		{"name too long", `{` + ok + `,"client_name":"` + strings.Repeat("a", 101) + `"}`, want{code: CodeInvalidClientMetadata}},
		{"empty name", `{` + ok + `,"client_name":""}`, want{code: CodeInvalidClientMetadata}},
		{"name a number", `{` + ok + `,"client_name":1}`, want{code: CodeInvalidClientMetadata}},
		{"unknown grant type", `{` + ok + `,"grant_types":["password"]}`, want{code: CodeInvalidClientMetadata}},
		{"implicit grant type", `{` + ok + `,"grant_types":["implicit"]}`, want{code: CodeInvalidClientMetadata}},
		{"empty grant types", `{` + ok + `,"grant_types":[]}`, want{code: CodeInvalidClientMetadata}},
		{"grant types a string", `{` + ok + `,"grant_types":"authorization_code"}`, want{code: CodeInvalidClientMetadata}},
		{"token response type", `{` + ok + `,"response_types":["token"]}`, want{code: CodeInvalidClientMetadata}},
		{"empty response types", `{` + ok + `,"response_types":[]}`, want{code: CodeInvalidClientMetadata}},
		{"bad application type", `{` + ok + `,"application_type":"desktop"}`, want{code: CodeInvalidClientMetadata}},
		{"bad scope", `{` + ok + `,"scope":"a  b"}`, want{code: CodeInvalidClientMetadata}},
		{"scope a number", `{` + ok + `,"scope":1}`, want{code: CodeInvalidClientMetadata}},
	}
	for _, c := range cases {
		reg, err := ParseRegistration([]byte(c.body))
		if c.want.code != "" {
			if err == nil || err.Code != c.want.code || err.Status != http.StatusBadRequest || !ValidDescription(err.Description) || err.Description == "" {
				t.Errorf("%s: error = %+v, want code %s", c.name, err, c.want.code)
			}
			continue
		}
		if err != nil || !reflect.DeepEqual(reg, c.want.reg) {
			t.Errorf("%s: ParseRegistration = %+v, %v; want %+v", c.name, reg, err, c.want.reg)
		}
	}
}

func authQuery(mutate func(url.Values)) url.Values {
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {"pbcl_abc"},
		"redirect_uri":          {"http://localhost:53682/callback"},
		"state":                 {"s t&a=te"},
		"code_challenge":        {rfcChallenge},
		"code_challenge_method": {"S256"},
		"resource":              {"https://broker.example/mcp"},
		"scope":                 {"bus"},
	}
	if mutate != nil {
		mutate(q)
	}
	return q
}

func TestParseAuthorize(t *testing.T) {
	r := ParseAuthorize(authQuery(func(q url.Values) { q.Set("response_mode", "query") }))
	want := AuthorizeRequest{
		ResponseType: "code", ClientID: "pbcl_abc", RedirectURI: "http://localhost:53682/callback", RedirectURIGiven: true,
		State: "s t&a=te", CodeChallenge: rfcChallenge, CodeChallengeMethod: "S256",
		Resource: "https://broker.example/mcp", ResourceGiven: true, Scope: "bus", ResponseMode: "query",
	}
	if !reflect.DeepEqual(r, want) {
		t.Errorf("ParseAuthorize = %+v, want %+v", r, want)
	}
	if err := r.Validate("https://broker.example/mcp"); err != nil {
		t.Errorf("Validate = %v", err)
	}
	if got := r.Duplicates(); len(got) != 0 {
		t.Errorf("Duplicates = %v", got)
	}

	absent := ParseAuthorize(url.Values{})
	if absent.RedirectURIGiven || absent.ResourceGiven {
		t.Errorf("absent parameters reported as given: %+v", absent)
	}
	empty := ParseAuthorize(url.Values{"redirect_uri": {""}, "resource": {""}})
	if !empty.RedirectURIGiven || !empty.ResourceGiven {
		t.Errorf("empty parameters not reported as given: %+v", empty)
	}
}

func TestParseAuthorizeDuplicates(t *testing.T) {
	q := authQuery(func(q url.Values) {
		q.Add("client_id", "other")
		q.Add("redirect_uri", "http://localhost:1/x")
		q.Add("state", "again")
		q.Add("unknown", "a")
		q.Add("unknown", "b")
	})
	r := ParseAuthorize(q)
	if r.ClientID != "pbcl_abc" || r.RedirectURI != "http://localhost:53682/callback" {
		t.Errorf("a duplicated parameter does not keep its first value: %+v", r)
	}
	if got, want := r.Duplicates(), []string{"client_id", "redirect_uri", "state"}; !reflect.DeepEqual(got, want) {
		t.Errorf("Duplicates = %v, want %v", got, want)
	}
	for name, dup := range map[string]bool{"client_id": true, "redirect_uri": true, "state": true, "scope": false, "unknown": false} {
		if got := r.IsDuplicated(name); got != dup {
			t.Errorf("IsDuplicated(%s) = %v, want %v", name, got, dup)
		}
	}
	if e := r.Validate("https://broker.example/mcp"); e == nil || e.Code != CodeInvalidRequest {
		t.Errorf("Validate with duplicates = %v", e)
	}
	// Only the parameter that was duplicated is reported.
	only := ParseAuthorize(authQuery(func(q url.Values) { q.Add("scope", "bus") }))
	if got := only.Duplicates(); !reflect.DeepEqual(got, []string{"scope"}) {
		t.Errorf("Duplicates = %v", got)
	}
	// The returned slice is a copy.
	got := only.Duplicates()
	got[0] = "x"
	if !only.IsDuplicated("scope") {
		t.Error("Duplicates returns the internal slice")
	}
}

func TestAuthorizeValidate(t *testing.T) {
	const resource = "https://broker.example/mcp"
	cases := []struct {
		name   string
		mutate func(url.Values)
		code   string
	}{
		{"valid", nil, ""},
		{"no resource", func(q url.Values) { q.Del("resource") }, ""},
		{"no scope", func(q url.Values) { q.Del("scope") }, ""},
		{"an empty scope", func(q url.Values) { q.Set("scope", "") }, ""},
		{"scope with offline_access", func(q url.Values) { q.Set("scope", "bus offline_access") }, ""},
		{"an unknown scope", func(q url.Values) { q.Set("scope", "files:read") }, ""},
		{"no state", func(q url.Values) { q.Del("state") }, ""},
		{"state of 1024 bytes", func(q url.Values) { q.Set("state", strings.Repeat("s", 1024)) }, ""},
		{"response_mode query", func(q url.Values) { q.Set("response_mode", "query") }, ""},
		{"an upper-case resource host", func(q url.Values) { q.Set("resource", "HTTPS://BROKER.example:443/mcp") }, ""},
		{"no response_type", func(q url.Values) { q.Del("response_type") }, CodeUnsupportedResponseType},
		{"response_type token", func(q url.Values) { q.Set("response_type", "token") }, CodeUnsupportedResponseType},
		{"response_mode fragment", func(q url.Values) { q.Set("response_mode", "fragment") }, CodeInvalidRequest},
		{"response_mode form_post", func(q url.Values) { q.Set("response_mode", "form_post") }, CodeInvalidRequest},
		{"no code_challenge_method", func(q url.Values) { q.Del("code_challenge_method") }, CodeInvalidRequest},
		{"plain", func(q url.Values) { q.Set("code_challenge_method", "plain") }, CodeInvalidRequest},
		{"s256 in lower case", func(q url.Values) { q.Set("code_challenge_method", "s256") }, CodeInvalidRequest},
		{"no code_challenge", func(q url.Values) { q.Del("code_challenge") }, CodeInvalidRequest},
		{"a short code_challenge", func(q url.Values) { q.Set("code_challenge", strings.Repeat("a", 42)) }, CodeInvalidRequest},
		{"a code_challenge with +", func(q url.Values) { q.Set("code_challenge", strings.Repeat("a", 42)+"+") }, CodeInvalidRequest},
		{"another resource", func(q url.Values) { q.Set("resource", "https://other.example/mcp") }, CodeInvalidTarget},
		{"another path", func(q url.Values) { q.Set("resource", "https://broker.example/other") }, CodeInvalidTarget},
		{"a trailing slash", func(q url.Values) { q.Set("resource", "https://broker.example/mcp/") }, CodeInvalidTarget},
		{"a session query", func(q url.Values) { q.Set("resource", "https://broker.example/mcp?session=laptop") }, CodeInvalidTarget},
		{"a fragment", func(q url.Values) { q.Set("resource", "https://broker.example/mcp#x") }, CodeInvalidTarget},
		{"an empty resource", func(q url.Values) { q.Set("resource", "") }, CodeInvalidTarget},
		{"scope with two spaces", func(q url.Values) { q.Set("scope", "bus  x") }, CodeInvalidScope},
		{"scope with a quote", func(q url.Values) { q.Set("scope", `a"b`) }, CodeInvalidScope},
		{"state of 1025 bytes", func(q url.Values) { q.Set("state", strings.Repeat("s", 1025)) }, CodeInvalidRequest},
	}
	for _, c := range cases {
		e := ParseAuthorize(authQuery(c.mutate)).Validate(resource)
		switch {
		case c.code == "" && e != nil:
			t.Errorf("%s: Validate = %v, want none", c.name, e)
		case c.code != "" && (e == nil || e.Code != c.code || !ValidDescription(e.Description) || e.Description == ""):
			t.Errorf("%s: Validate = %v, want %s", c.name, e, c.code)
		}
	}
	// The order of the checks: response_type before PKCE before resource.
	q := authQuery(func(q url.Values) {
		q.Set("response_type", "token")
		q.Del("code_challenge")
		q.Set("resource", "https://other.example/mcp")
	})
	if e := ParseAuthorize(q).Validate(resource); e == nil || e.Code != CodeUnsupportedResponseType {
		t.Errorf("order: %v", e)
	}
	q.Set("response_type", "code")
	if e := ParseAuthorize(q).Validate(resource); e == nil || e.Code != CodeInvalidRequest {
		t.Errorf("order: %v", e)
	}
	q.Set("code_challenge", rfcChallenge)
	if e := ParseAuthorize(q).Validate(resource); e == nil || e.Code != CodeInvalidTarget {
		t.Errorf("order: %v", e)
	}
}

func tokenForm(grant string, kv ...string) url.Values {
	q := url.Values{"grant_type": {grant}}
	for i := 0; i < len(kv); i += 2 {
		q.Add(kv[i], kv[i+1])
	}
	return q
}

func TestParseTokenRequest(t *testing.T) {
	code := []string{"code", "pbac_x", "client_id", "pbcl_abc", "code_verifier", rfcVerifier}
	cases := []struct {
		name string
		form url.Values
		want TokenRequest
		code string
	}{
		{"a code", tokenForm("authorization_code", code...), TokenRequest{
			GrantType: "authorization_code", Code: "pbac_x", ClientID: "pbcl_abc", CodeVerifier: rfcVerifier,
		}, ""},
		{"a code with everything", tokenForm("authorization_code", append(code, "redirect_uri", "http://localhost:1/cb", "resource", "HTTPS://Broker.example/mcp", "scope", "bus")...), TokenRequest{
			GrantType: "authorization_code", Code: "pbac_x", ClientID: "pbcl_abc", CodeVerifier: rfcVerifier,
			RedirectURI: "http://localhost:1/cb", RedirectURIGiven: true, Resource: "https://broker.example/mcp",
		}, ""},
		{"a refresh token", tokenForm("refresh_token", "refresh_token", "pbrt_x", "client_id", "pbcl_abc"), TokenRequest{
			GrantType: "refresh_token", RefreshToken: "pbrt_x", ClientID: "pbcl_abc",
		}, ""},
		{"a refresh token with a resource", tokenForm("refresh_token", "refresh_token", "pbrt_x", "client_id", "pbcl_abc", "resource", "https://other.example/mcp"), TokenRequest{
			GrantType: "refresh_token", RefreshToken: "pbrt_x", ClientID: "pbcl_abc", Resource: "https://other.example/mcp",
		}, ""},
		{"no grant_type", url.Values{"code": {"x"}}, TokenRequest{}, CodeInvalidRequest},
		{"password", tokenForm("password", "username", "a"), TokenRequest{}, CodeUnsupportedGrantType},
		{"client_credentials", tokenForm("client_credentials"), TokenRequest{}, CodeUnsupportedGrantType},
		{"no code", tokenForm("authorization_code", "client_id", "c", "code_verifier", rfcVerifier), TokenRequest{}, CodeInvalidRequest},
		{"no client_id", tokenForm("authorization_code", "code", "c", "code_verifier", rfcVerifier), TokenRequest{}, CodeInvalidRequest},
		{"no code_verifier", tokenForm("authorization_code", "code", "c", "client_id", "c"), TokenRequest{}, CodeInvalidRequest},
		{"a short verifier", tokenForm("authorization_code", "code", "c", "client_id", "c", "code_verifier", "short"), TokenRequest{}, CodeInvalidGrant},
		{"no refresh_token", tokenForm("refresh_token", "client_id", "c"), TokenRequest{}, CodeInvalidRequest},
		{"a refresh without client_id", tokenForm("refresh_token", "refresh_token", "r"), TokenRequest{}, CodeInvalidRequest},
		{"a repeated code", tokenForm("authorization_code", append(code, "code", "other")...), TokenRequest{}, CodeInvalidRequest},
		{"a repeated grant_type", tokenForm("authorization_code", append(code, "grant_type", "refresh_token")...), TokenRequest{}, CodeInvalidRequest},
		{"a repeated client_id", tokenForm("refresh_token", "refresh_token", "r", "client_id", "a", "client_id", "b"), TokenRequest{}, CodeInvalidRequest},
		{"a bad resource", tokenForm("authorization_code", append(code, "resource", "https://broker.example/mcp#x")...), TokenRequest{}, CodeInvalidTarget},
		{"an empty resource", tokenForm("authorization_code", append(code, "resource", "")...), TokenRequest{}, CodeInvalidTarget},
		{"a bad scope", tokenForm("authorization_code", append(code, "scope", "a  b")...), TokenRequest{}, CodeInvalidScope},
	}
	for _, c := range cases {
		got, e := ParseTokenRequest(c.form)
		if c.code != "" {
			if e == nil || e.Code != c.code || !ValidDescription(e.Description) || e.Description == "" {
				t.Errorf("%s: error = %v, want %s", c.name, e, c.code)
			}
			if got != (TokenRequest{}) {
				t.Errorf("%s: a refused request returned %+v", c.name, got)
			}
			continue
		}
		if e != nil || got != c.want {
			t.Errorf("%s: ParseTokenRequest = %+v, %v; want %+v", c.name, got, e, c.want)
		}
	}
}

func TestParseRevoke(t *testing.T) {
	got, e := ParseRevoke(url.Values{"token": {"pbrt_x"}, "client_id": {"pbcl_abc"}, "token_type_hint": {"refresh_token"}})
	if e != nil || got != (RevokeRequest{Token: "pbrt_x", TokenTypeHint: "refresh_token", ClientID: "pbcl_abc"}) {
		t.Errorf("ParseRevoke = %+v, %v", got, e)
	}
	got, e = ParseRevoke(url.Values{"token": {"pbrt_x"}, "client_id": {"pbcl_abc"}, "token_type_hint": {"unknown"}})
	if e != nil || got.TokenTypeHint != "unknown" {
		t.Errorf("an unknown hint: %+v, %v", got, e)
	}
	for name, q := range map[string]url.Values{
		"no token":     {"client_id": {"c"}},
		"no client_id": {"token": {"t"}},
		"nothing":      {},
		"two tokens":   {"token": {"a", "b"}, "client_id": {"c"}},
		"two clients":  {"token": {"a"}, "client_id": {"c", "d"}},
		"two hints":    {"token": {"a"}, "client_id": {"c"}, "token_type_hint": {"x", "y"}},
	} {
		if _, e := ParseRevoke(q); e == nil || e.Code != CodeInvalidRequest || !ValidDescription(e.Description) {
			t.Errorf("%s: error = %v", name, e)
		}
	}
}

// TestErrorsNeverQuoteTheirInput: no error of a parser holds the secret that
// was in the request.
func TestErrorsNeverQuoteTheirInput(t *testing.T) {
	secret := "sEcReT" + strings.Repeat("x", 40)
	var errs []string
	add := func(e *Error) {
		if e != nil {
			errs = append(errs, e.Error())
		}
	}
	for _, grant := range []string{"authorization_code", "refresh_token", secret} {
		_, e := ParseTokenRequest(tokenForm(grant, "code", secret, "client_id", secret, "code_verifier", secret, "refresh_token", secret, "resource", secret, "scope", secret+" \x01"))
		add(e)
	}
	_, e := ParseTokenRequest(tokenForm("authorization_code", "code", secret, "client_id", secret, "code_verifier", secret, "resource", secret))
	add(e)
	for _, name := range []string{"response_type", "response_mode", "code_challenge_method", "code_challenge", "resource", "scope", "state"} {
		add(ParseAuthorize(url.Values{name: {secret}}).Validate("https://broker.example/mcp"))
	}
	_, e = ParseRegistration([]byte(`{"redirect_uris":["` + secret + `"]}`))
	add(e)
	_, e = ParseRegistration([]byte(`{"redirect_uris":["https://x.example/cb"],"client_name":"` + secret + "\u202e" + `"}`))
	add(e)
	_, e = ParseRegistration([]byte(secret))
	add(e)
	if len(errs) < 8 {
		t.Fatalf("only %d errors were produced", len(errs))
	}
	for _, msg := range errs {
		if strings.Contains(msg, secret) || strings.Contains(msg, "sEcReT") {
			t.Errorf("an error quotes its input: %s", msg)
		}
	}
}

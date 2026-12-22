package oidc

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

type tokenFixture struct {
	set   *KeySet
	rsa   any
	ec    any
	ed    any
	other any
}

func newTokenFixture(t *testing.T) tokenFixture {
	t.Helper()
	a, b, _ := rsaKeys(t)
	ec, ed := p256(t), ed25519Key(t)
	set, err := ParseJWKS(jwksOf(t,
		jwkJSON(t, &a.PublicKey, "rsa", "", "sig"),
		jwkJSON(t, &ec.PublicKey, "ec", "", "sig"),
		jwkJSON(t, ed.Public(), "ed", "", "sig"),
	))
	if err != nil {
		t.Fatal(err)
	}
	return tokenFixture{set: set, rsa: a, ec: ec, ed: ed, other: b}
}

func (f tokenFixture) expect() Expect {
	return Expect{Issuer: testIssuer, ClientID: testClient, Now: testNow}
}

func (f tokenFixture) rs256(t *testing.T, claims map[string]any) string {
	t.Helper()
	return signJWS(t, "RS256", f.rsa, map[string]any{"kid": "rsa"}, mustJSON(t, claims))
}

func TestVerifyIDTokenValid(t *testing.T) {
	f := newTokenFixture(t)
	payload := mustJSON(t, merge(validClaims(), map[string]any{"azp": testClient, "aud": []string{testClient}}))
	for name, tok := range map[string]string{
		"RS256":        signJWS(t, "RS256", f.rsa, map[string]any{"kid": "rsa"}, payload),
		"ES256":        signJWS(t, "ES256", f.ec, map[string]any{"kid": "ec"}, payload),
		"EdDSA":        signJWS(t, "EdDSA", f.ed, map[string]any{"kid": "ed"}, payload),
		"typ jwt":      signJWS(t, "RS256", f.rsa, map[string]any{"kid": "rsa", "typ": "jwt"}, payload),
		"typ JWT":      signJWS(t, "RS256", f.rsa, map[string]any{"kid": "rsa", "typ": "JWT"}, payload),
		"no kid ES256": signJWS(t, "ES256", f.ec, map[string]any{}, payload),
	} {
		t.Run(name, func(t *testing.T) {
			claims, err := VerifyIDToken(tok, f.set, f.expect())
			if err != nil {
				t.Fatal(err)
			}
			if claims.Subject() != "user-1" {
				t.Errorf("Subject = %q", claims.Subject())
			}
		})
	}
}

func TestVerifyIDTokenRefusals(t *testing.T) {
	f := newTokenFixture(t)
	secret := []byte(testClient)
	rs := func(over map[string]any) string { return f.rs256(t, merge(validClaims(), over)) }
	signed := func(alg string, key any, hdr map[string]any) string {
		return signJWS(t, alg, key, hdr, mustJSON(t, validClaims()))
	}
	good := rs(nil)
	parts := strings.Split(good, ".")
	jsonSer := `{"payload":"` + parts[1] + `","signatures":[{"protected":"` + parts[0] + `","signature":"` + parts[2] + `"},{"protected":"` + parts[0] + `","signature":"` + parts[2] + `"}]}`
	badSig := parts[0] + "." + parts[1] + "." + b64(make([]byte, 256))
	otherKey := signJWS(t, "RS256", f.other, map[string]any{"kid": "rsa"}, mustJSON(t, validClaims()))

	tests := []struct {
		name  string
		token string
		want  error
	}{
		{"alg none", signed("none", nil, map[string]any{"kid": "rsa"}), ErrTokenAlg},
		{"alg none without signature part", parts[0][:0] + b64([]byte(`{"alg":"none"}`)) + "." + parts[1] + ".", ErrTokenAlg},
		{"alg HS256 signed with the client id", signed("HS256", secret, map[string]any{"kid": "rsa"}), ErrTokenAlg},
		{"alg HS512", signed("HS512", secret, map[string]any{}), ErrTokenAlg},
		{"alg RS384", signed("RS384", f.rsa, map[string]any{"kid": "rsa"}), ErrTokenAlg},
		{"alg missing", signed("RS256", f.rsa, map[string]any{"kid": "rsa", "alg": nil}), ErrTokenAlg},
		{"crit header", signed("RS256", f.rsa, map[string]any{"kid": "rsa", "crit": []string{"exp"}, "exp": 1}), ErrTokenMalformed},
		{"typ at+jwt", signed("RS256", f.rsa, map[string]any{"kid": "rsa", "typ": "at+jwt"}), ErrTokenMalformed},
		{"typ not a string", signed("RS256", f.rsa, map[string]any{"kid": "rsa", "typ": 1}), ErrTokenMalformed},
		{"two signatures (JSON serialization)", jsonSer, ErrTokenMalformed},
		{"not three parts", "a.b", ErrTokenMalformed},
		{"four parts", good + ".x", ErrTokenMalformed},
		{"header not base64", "!!!." + parts[1] + "." + parts[2], ErrTokenMalformed},
		{"header not JSON", b64([]byte("x")) + "." + parts[1] + "." + parts[2], ErrTokenMalformed},
		{"empty", "", ErrTokenMalformed},
		{"bad signature", badSig, ErrTokenSignature},
		{"signed by another key", otherKey, ErrTokenSignature},
		{"unknown kid", signed("RS256", f.rsa, map[string]any{"kid": "gone"}), ErrKeyNotFound},
		{"kid of another algorithm", signed("RS256", f.rsa, map[string]any{"kid": "ec"}), ErrKeyAlg},
		{"no kid, no key of the algorithm", signJWS(t, "ES256", f.ec, map[string]any{"kid": "x"}, mustJSON(t, validClaims())), ErrKeyNotFound},
		{"payload not an object", signJWS(t, "RS256", f.rsa, map[string]any{"kid": "rsa"}, []byte(`[]`)), ErrTokenPayload},
		{"payload with a repeated member", signJWS(t, "RS256", f.rsa, map[string]any{"kid": "rsa"}, []byte(`{"iss":"x","iss":"y"}`)), ErrTokenPayload},
		{"payload not UTF-8", signJWS(t, "RS256", f.rsa, map[string]any{"kid": "rsa"}, []byte("{\"iss\":\"\xff\"}")), ErrTokenPayload},
		{"iss off by one byte", rs(map[string]any{"iss": testIssuer + "/"}), ErrTokenIssuer},
		{"iss missing", rs(map[string]any{"iss": nil}), ErrTokenIssuer},
		{"iss not a string", rs(map[string]any{"iss": 1}), ErrTokenIssuer},
		{"aud without the client id", rs(map[string]any{"aud": "someone-else"}), ErrTokenAudience},
		{"aud array without the client id", rs(map[string]any{"aud": []string{"a", "b"}}), ErrTokenAudience},
		{"aud with the client id and another member", rs(map[string]any{"aud": []string{testClient, "other"}}), ErrTokenAudience},
		{"aud empty array", rs(map[string]any{"aud": []string{}}), ErrTokenAudience},
		{"aud missing", rs(map[string]any{"aud": nil}), ErrTokenAudience},
		{"aud a number", rs(map[string]any{"aud": 1}), ErrTokenAudience},
		{"azp of another client", rs(map[string]any{"azp": "other"}), ErrTokenParty},
		{"azp not a string", rs(map[string]any{"azp": 1}), ErrTokenParty},
		{"exp 61 s ago", rs(map[string]any{"exp": testNow.Add(-61 * time.Second).Unix()}), ErrTokenExpired},
		{"exp missing", rs(map[string]any{"exp": nil}), ErrTokenExpired},
		{"exp a string", rs(map[string]any{"exp": "1900000000"}), ErrTokenExpired},
		{"exp negative", rs(map[string]any{"exp": -1}), ErrTokenExpired},
		{"iat missing", rs(map[string]any{"iat": nil}), ErrTokenIssuedAt},
		{"iat 61 s ahead", rs(map[string]any{"iat": testNow.Add(61 * time.Second).Unix()}), ErrTokenIssuedAt},
		{"nbf ahead", rs(map[string]any{"nbf": testNow.Add(61 * time.Second).Unix()}), ErrTokenNotBefore},
		{"nbf not a number", rs(map[string]any{"nbf": "soon"}), ErrTokenNotBefore},
		{"sub missing", rs(map[string]any{"sub": nil}), ErrTokenSubject},
		{"sub empty", rs(map[string]any{"sub": ""}), ErrTokenSubject},
		{"sub of 256 bytes", rs(map[string]any{"sub": strings.Repeat("a", 256)}), ErrTokenSubject},
		{"sub with a control byte", rs(map[string]any{"sub": "a\x01b"}), ErrTokenSubject},
		{"sub a number", rs(map[string]any{"sub": 7}), ErrTokenSubject},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := VerifyIDToken(tt.token, f.set, f.expect())
			if !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
			if strings.Contains(err.Error(), tt.token) && tt.token != "" {
				t.Error("the error quotes the token")
			}
		})
	}
}

func TestVerifyIDTokenTimes(t *testing.T) {
	f := newTokenFixture(t)
	for name, tt := range map[string]struct {
		over  map[string]any
		login bool
		ok    bool
	}{
		"exp 59 s ago":            {map[string]any{"exp": testNow.Add(-59 * time.Second).Unix()}, false, true},
		"exp 60 s ago":            {map[string]any{"exp": testNow.Add(-60 * time.Second).Unix()}, false, false},
		"exp a fraction":          {map[string]any{"exp": float64(testNow.Unix()) + 30.5}, false, true},
		"iat 59 s ahead":          {map[string]any{"iat": testNow.Add(59 * time.Second).Unix()}, false, true},
		"iat 60 s ahead":          {map[string]any{"iat": testNow.Add(60 * time.Second).Unix()}, false, true},
		"nbf 59 s ahead":          {map[string]any{"nbf": testNow.Add(59 * time.Second).Unix()}, false, true},
		"iat 11 minutes old":      {map[string]any{"iat": testNow.Add(-11 * time.Minute).Unix()}, false, true},
		"iat 11 minutes at login": {map[string]any{"iat": testNow.Add(-11 * time.Minute).Unix()}, true, false},
		"iat 9 minutes at login":  {map[string]any{"iat": testNow.Add(-9 * time.Minute).Unix()}, true, true},
	} {
		t.Run(name, func(t *testing.T) {
			want := f.expect()
			want.Login = tt.login
			_, err := VerifyIDToken(f.rs256(t, merge(validClaims(), tt.over)), f.set, want)
			if (err == nil) != tt.ok {
				t.Errorf("err = %v, want ok=%v", err, tt.ok)
			}
		})
	}
}

func TestVerifyIDTokenNonce(t *testing.T) {
	f := newTokenFixture(t)
	want := f.expect()
	want.CheckNonce, want.Nonce = true, "n-0"
	for name, tt := range map[string]struct {
		over map[string]any
		want Expect
		ok   bool
	}{
		"right":                  {nil, want, true},
		"wrong":                  {map[string]any{"nonce": "n-1"}, want, false},
		"absent":                 {map[string]any{"nonce": nil}, want, false},
		"not a string":           {map[string]any{"nonce": 5}, want, false},
		"unchecked and absent":   {map[string]any{"nonce": nil}, f.expect(), true},
		"unchecked and wrong":    {map[string]any{"nonce": "x"}, f.expect(), true},
		"empty expected nonce":   {map[string]any{"nonce": ""}, Expect{Issuer: testIssuer, ClientID: testClient, Now: testNow, CheckNonce: true}, false},
		"prefix of the expected": {map[string]any{"nonce": "n-"}, want, false},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := VerifyIDToken(f.rs256(t, merge(validClaims(), tt.over)), f.set, tt.want)
			if (err == nil) != tt.ok {
				t.Errorf("err = %v, want ok=%v", err, tt.ok)
			}
			if err != nil && !errors.Is(err, ErrTokenNonce) {
				t.Errorf("err = %v, want ErrTokenNonce", err)
			}
		})
	}
}

func TestVerifyIDTokenSize(t *testing.T) {
	f := newTokenFixture(t)
	// grow the padding until the token is within one base64 group of the bound
	pad := 12000
	var atLimit string
	for range 6 {
		atLimit = f.rs256(t, merge(validClaims(), map[string]any{"pad": strings.Repeat("a", pad)}))
		d := MaxIDTokenBytes - len(atLimit)
		if d >= 0 && d < 4 {
			break
		}
		pad += d * 3 / 4
	}
	if d := MaxIDTokenBytes - len(atLimit); d < 0 || d >= 4 {
		t.Fatalf("test token is %d bytes", len(atLimit))
	}
	if _, err := VerifyIDToken(atLimit, f.set, f.expect()); err != nil {
		t.Errorf("a token of %d bytes: %v", len(atLimit), err)
	}
	over := atLimit + strings.Repeat("A", MaxIDTokenBytes+1-len(atLimit))
	if _, err := VerifyIDToken(over, f.set, f.expect()); !errors.Is(err, ErrTokenTooLarge) {
		t.Errorf("err = %v, want ErrTokenTooLarge", err)
	}
}

func TestVerifyIDTokenDefaultsToNow(t *testing.T) {
	f := newTokenFixture(t)
	now := time.Now()
	claims := merge(validClaims(), map[string]any{"exp": now.Add(time.Hour).Unix(), "iat": now.Unix()})
	want := Expect{Issuer: testIssuer, ClientID: testClient}
	if _, err := VerifyIDToken(f.rs256(t, claims), f.set, want); err != nil {
		t.Errorf("a zero Now should be the current time: %v", err)
	}
}

func TestVerifyIDTokenAlgorithmConfusion(t *testing.T) {
	// the public key of the issuer used as an HMAC secret must not verify
	f := newTokenFixture(t)
	a, _, _ := rsaKeys(t)
	secret := mustJSON(t, jwkJSON(t, &a.PublicKey, "rsa", "", "sig"))
	tok := signJWS(t, "HS256", secret, map[string]any{"kid": "rsa"}, mustJSON(t, validClaims()))
	if _, err := VerifyIDToken(tok, f.set, f.expect()); !errors.Is(err, ErrTokenAlg) {
		t.Errorf("err = %v, want ErrTokenAlg", err)
	}
	// an ES256 header with an RSA-signed body: the key of the header's algorithm is the EC key
	tok = signJWS(t, "RS256", f.rsa, map[string]any{"kid": "ec"}, mustJSON(t, validClaims()))
	if _, err := VerifyIDToken(tok, f.set, f.expect()); err == nil {
		t.Error("a token naming the EC key's kid under RS256 verified")
	}
}

func TestErrorsQuoteNothing(t *testing.T) {
	f := newTokenFixture(t)
	const marker = "SECRET-MARKER-9f3a"
	claims := merge(validClaims(), map[string]any{"sub": marker + strings.Repeat("a", 300), "nonce": marker, "iss": marker, "email": marker})
	tok := f.rs256(t, claims)
	for _, want := range []Expect{
		f.expect(),
		{Issuer: marker + "x", ClientID: testClient, Now: testNow},
		{Issuer: marker, ClientID: testClient, Now: testNow, CheckNonce: true, Nonce: marker + "y"},
	} {
		_, err := VerifyIDToken(tok, f.set, want)
		if err == nil {
			continue
		}
		if strings.Contains(err.Error(), marker) || strings.Contains(err.Error(), tok[:20]) {
			t.Errorf("error holds secret material: %v", err)
		}
	}
}

func TestClaimsAccessors(t *testing.T) {
	c, err := ParseClaims([]byte(`{
		"s": "text", "n": 5, "nul": null, "b": true, "bf": false, "bs": "true",
		"arr": ["a","b"], "one": "solo", "mixed": ["a", 1], "nulls": ["a", null], "obj": {},
		"_claim_names": {"groups": "src1"}, "_claim_sources": {"src1": {"endpoint": "https://x.example"}}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	t.Run("String", func(t *testing.T) {
		for _, tt := range []struct {
			name           string
			val            string
			present, valid bool
		}{
			{"s", "text", true, true},
			{"n", "", true, false},
			{"nul", "", false, true},
			{"absent", "", false, true},
			{"arr", "", true, false},
			{"groups", "", false, true},
		} {
			v, p, ok := c.String(tt.name)
			if v != tt.val || p != tt.present || ok != tt.valid {
				t.Errorf("String(%q) = %q, %v, %v; want %q, %v, %v", tt.name, v, p, ok, tt.val, tt.present, tt.valid)
			}
		}
	})
	t.Run("Strings", func(t *testing.T) {
		for _, tt := range []struct {
			name           string
			val            []string
			present, valid bool
		}{
			{"arr", []string{"a", "b"}, true, true},
			{"one", []string{"solo"}, true, true},
			{"mixed", nil, true, false},
			{"nulls", nil, true, false},
			{"n", nil, true, false},
			{"obj", nil, true, false},
			{"nul", nil, false, true},
			{"absent", nil, false, true},
			{"groups", nil, false, true},
		} {
			v, p, ok := c.Strings(tt.name)
			if fmt.Sprint(v) != fmt.Sprint(tt.val) || p != tt.present || ok != tt.valid {
				t.Errorf("Strings(%q) = %v, %v, %v; want %v, %v, %v", tt.name, v, p, ok, tt.val, tt.present, tt.valid)
			}
		}
	})
	t.Run("Bool", func(t *testing.T) {
		for _, tt := range []struct {
			name           string
			val            bool
			present, valid bool
		}{
			{"b", true, true, true},
			{"bf", false, true, true},
			{"bs", false, true, false},
			{"n", false, true, false},
			{"nul", false, false, true},
			{"absent", false, false, true},
		} {
			v, p, ok := c.Bool(tt.name)
			if v != tt.val || p != tt.present || ok != tt.valid {
				t.Errorf("Bool(%q) = %v, %v, %v; want %v, %v, %v", tt.name, v, p, ok, tt.val, tt.present, tt.valid)
			}
		}
	})
	t.Run("zero value", func(t *testing.T) {
		var z Claims
		if _, p, ok := z.String("x"); p || !ok {
			t.Error("a zero Claims holds a claim")
		}
		if z.Subject() != "" {
			t.Error("Subject of a zero Claims")
		}
	})
	t.Run("ParseClaims refuses", func(t *testing.T) {
		for _, body := range []string{"", "[]", `{"a":1,"a":2}`, "{\"a\":\"\xff\"}", `{} {}`} {
			if _, err := ParseClaims([]byte(body)); err == nil {
				t.Errorf("ParseClaims(%q) = nil", body)
			}
		}
	})
}

func TestClaimsAndAnswersPrintNothing(t *testing.T) {
	c, err := ParseClaims([]byte(`{"email":"alice@example.org","sub":"s-1"}`))
	if err != nil {
		t.Fatal(err)
	}
	a := &TokenAnswer{AccessToken: "at-secret", IDToken: "idt-secret", RefreshToken: "rt-secret"}
	for _, v := range []any{c, &c, a, *a} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			out := fmt.Sprintf(format, v)
			for _, secret := range []string{"alice", "s-1", "at-secret", "idt-secret", "rt-secret"} {
				if strings.Contains(out, secret) {
					t.Errorf("%s of %T prints %q: %s", format, v, secret, out)
				}
			}
		}
	}
}

func TestClaimsHasAndFill(t *testing.T) {
	idc, err := ParseClaims([]byte(`{"sub":"s","email":"a@example.org","groups":null}`))
	if err != nil {
		t.Fatal(err)
	}
	info, err := ParseClaims([]byte(`{"sub":"s","email":"b@example.org","groups":["eng"],"name":"Alice","email_verified":true}`))
	if err != nil {
		t.Fatal(err)
	}
	if !idc.Has("email") || idc.Has("groups") || idc.Has("missing") {
		t.Fatalf("Has: email=%v groups(null)=%v missing=%v", idc.Has("email"), idc.Has("groups"), idc.Has("missing"))
	}
	filled := idc.Fill(info, []string{"email", "groups", "email_verified", "absent"})
	if email, _, _ := filled.String("email"); email != "a@example.org" {
		t.Fatalf("Fill replaced a claim the token has: %q", email)
	}
	if groups, present, ok := filled.Strings("groups"); !present || !ok || len(groups) != 1 || groups[0] != "eng" {
		t.Fatalf("Fill did not take groups: %v %v %v", groups, present, ok)
	}
	// The answer names another address: whether it is verified says nothing
	// of the token's address.
	if filled.Has("email_verified") {
		t.Fatalf("Fill took email_verified of another address")
	}
	if filled.Has("name") || filled.Has("absent") {
		t.Fatal("Fill took a claim that was not asked for")
	}
	if idc.Has("email_verified") {
		t.Fatal("Fill changed its receiver")
	}
}

// TestClaimsFillTakesTheAddressClaimsTogether: email and email_verified are
// never mixed from the token and the userinfo answer.
func TestClaimsFillTakesTheAddressClaimsTogether(t *testing.T) {
	names := []string{"email", "email_verified"}
	tests := []struct {
		name, token, info      string
		wantEmail              string
		wantVerified, verified bool
	}{
		{"neither in the token", `{"sub":"s"}`, `{"sub":"s","email":"b@example.org","email_verified":true}`, "b@example.org", true, true},
		{"the same address", `{"sub":"s","email":"a@example.org"}`, `{"sub":"s","email":"a@example.org","email_verified":true}`, "a@example.org", true, true},
		{"the same address, other case", `{"sub":"s","email":"a@example.org"}`, `{"sub":"s","email":"A@example.org","email_verified":true}`, "a@example.org", false, false},
		{"another address", `{"sub":"s","email":"a@example.org"}`, `{"sub":"s","email":"b@example.org","email_verified":true}`, "a@example.org", false, false},
		{"no address in the answer", `{"sub":"s","email":"a@example.org"}`, `{"sub":"s","email_verified":true}`, "a@example.org", false, false},
		{"only the flag in the token", `{"sub":"s","email_verified":false}`, `{"sub":"s","email":"b@example.org","email_verified":true}`, "", true, false},
		{"both in the token", `{"sub":"s","email":"a@example.org","email_verified":false}`, `{"sub":"s","email":"a@example.org","email_verified":true}`, "a@example.org", true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			token, err := ParseClaims([]byte(tt.token))
			if err != nil {
				t.Fatal(err)
			}
			info, err := ParseClaims([]byte(tt.info))
			if err != nil {
				t.Fatal(err)
			}
			filled := token.Fill(info, names)
			if email, _, _ := filled.String("email"); email != tt.wantEmail {
				t.Errorf("email = %q, want %q", email, tt.wantEmail)
			}
			v, present, _ := filled.Bool("email_verified")
			if present != tt.wantVerified || v != tt.verified {
				t.Errorf("email_verified = %v (present %v), want %v (present %v)", v, present, tt.verified, tt.wantVerified)
			}
		})
	}
}

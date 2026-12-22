package oidc

import (
	"errors"
	"strings"
	"testing"
)

func TestParseTokenAnswerGrant(t *testing.T) {
	a, err := ParseTokenAnswer(200, []byte(`{"access_token":"at","token_type":"bearer","id_token":"idt","refresh_token":"rt","expires_in":3600,"scope":"openid email","extra":1}`))
	if err != nil {
		t.Fatal(err)
	}
	if a.AccessToken != "at" || a.IDToken != "idt" || a.RefreshToken != "rt" {
		t.Errorf("answer = %#v", *a)
	}
	minimal, err := ParseTokenAnswer(200, []byte(`{"access_token":"at","token_type":"Bearer"}`))
	if err != nil || minimal.IDToken != "" || minimal.RefreshToken != "" {
		t.Errorf("minimal answer = %v, %v", minimal, err)
	}
	if a, err := ParseTokenAnswer(200, []byte(`{"access_token":"at","token_type":"BEARER","refresh_token":null}`)); err != nil || a.RefreshToken != "" {
		t.Errorf("null refresh token: %v, %v", a, err)
	}
	// expires_in and scope are not read: an odd shape of either loses nothing.
	if a, err := ParseTokenAnswer(200, []byte(`{"access_token":"at","token_type":"Bearer","expires_in":"3599","scope":["openid"]}`)); err != nil || a.AccessToken != "at" {
		t.Errorf("expires_in a string, scope an array: %v, %v", a, err)
	}
}

func TestParseTokenAnswerProtocolErrors(t *testing.T) {
	for _, tt := range []struct {
		name   string
		status int
		body   string
		code   string
	}{
		{"authorization_pending", 400, `{"error":"authorization_pending"}`, CodeAuthorizationPending},
		{"slow_down", 400, `{"error":"slow_down","error_description":"x"}`, CodeSlowDown},
		{"expired_token", 400, `{"error":"expired_token"}`, CodeExpiredToken},
		{"access_denied", 400, `{"error":"access_denied"}`, CodeAccessDenied},
		{"invalid_grant", 400, `{"error":"invalid_grant"}`, CodeInvalidGrant},
		{"invalid_client", 401, `{"error":"invalid_client"}`, "invalid_client"},
		{"429", 429, `{"error":"rate_limited"}`, "rate_limited"},
		{"error is no code", 400, `{"error":"Bad Thing! SECRET-9"}`, ""},
		{"error too long", 400, `{"error":"` + strings.Repeat("a", 65) + `"}`, ""},
		{"error missing", 400, `{}`, ""},
		{"error not a string", 400, `{"error":7}`, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a, err := ParseTokenAnswer(tt.status, []byte(tt.body))
			var te *TokenError
			if a != nil || !errors.As(err, &te) {
				t.Fatalf("got %v, %v; want a *TokenError", a, err)
			}
			if te.Code != tt.code || te.Status != tt.status || ErrorCode(err) != tt.code {
				t.Errorf("Code=%q Status=%d, want %q %d", te.Code, te.Status, tt.code, tt.status)
			}
			if strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "Bad Thing") {
				t.Errorf("the error repeats the reply: %v", err)
			}
		})
	}
	if ErrorCode(errors.New("x")) != "" || ErrorCode(nil) != "" {
		t.Error("ErrorCode of a foreign error is not empty")
	}
}

func TestParseTokenAnswerUnusable(t *testing.T) {
	big := `{"access_token":"at","token_type":"Bearer","x":"` + strings.Repeat("a", MaxTokenAnswerBytes) + `"}`
	for name, tt := range map[string]struct {
		status int
		body   string
	}{
		"not JSON":              {200, `<html>`},
		"empty body":            {200, ``},
		"array":                 {200, `[]`},
		"error body on 200":     {200, `{"error":"invalid_grant"}`},
		"no access token":       {200, `{"token_type":"Bearer"}`},
		"empty access token":    {200, `{"access_token":"","token_type":"Bearer"}`},
		"access token a number": {200, `{"access_token":1,"token_type":"Bearer"}`},
		"no token type":         {200, `{"access_token":"at"}`},
		"mac token type":        {200, `{"access_token":"at","token_type":"mac"}`},
		"id token a number":     {200, `{"access_token":"at","token_type":"Bearer","id_token":5}`},
		"repeated member":       {200, `{"access_token":"a","access_token":"b","token_type":"Bearer"}`},
		"id token over 16 KiB":  {200, `{"access_token":"at","token_type":"Bearer","id_token":"` + strings.Repeat("a", MaxIDTokenBytes+1) + `"}`},
		"refresh token over 8K": {200, `{"access_token":"at","token_type":"Bearer","refresh_token":"` + strings.Repeat("a", MaxRefreshTokenBytes+1) + `"}`},
		"answer over 64 KiB":    {200, big},
		"201":                   {201, `{"access_token":"at","token_type":"Bearer"}`},
		"302":                   {302, `{}`},
		"500":                   {500, `{"error":"server_error"}`},
		"503 with html":         {503, `<html>`},
		"400 with html":         {400, `<html>`},
		"400 with an array":     {400, `[]`},
		"400 repeated error":    {400, `{"error":"a","error":"b"}`},
	} {
		a, err := ParseTokenAnswer(tt.status, []byte(tt.body))
		if a != nil || !errors.Is(err, ErrTokenAnswer) {
			t.Errorf("%s: got %v, %v; want ErrTokenAnswer", name, a, err)
		}
	}
	// the bounds themselves are accepted
	ok := `{"access_token":"at","token_type":"Bearer","refresh_token":"` + strings.Repeat("a", MaxRefreshTokenBytes) + `"}`
	if _, err := ParseTokenAnswer(200, []byte(ok)); err != nil {
		t.Errorf("a refresh token of 8 KiB: %v", err)
	}
}

func TestSafeCode(t *testing.T) {
	for in, want := range map[string]string{
		"invalid_grant": "invalid_grant", "a1_b2": "a1_b2", "": "", "Invalid": "", "a b": "",
		"a-b": "", strings.Repeat("a", 64): strings.Repeat("a", 64), strings.Repeat("a", 65): "",
	} {
		if got := SafeCode(in); got != want {
			t.Errorf("SafeCode(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRotatedRefreshToken(t *testing.T) {
	big := `{"refresh_token":"rt","x":"` + strings.Repeat("a", MaxTokenAnswerBytes) + `"}`
	for name, tt := range map[string]struct {
		status   int
		body     string
		want     string
		answered bool
	}{
		"a grant":                     {200, `{"access_token":"at","token_type":"Bearer","refresh_token":"rt"}`, "rt", true},
		"expires_in a string":         {200, `{"access_token":"at","token_type":"Bearer","expires_in":"3599","refresh_token":"rt"}`, "rt", true},
		"another token type":          {200, `{"access_token":"at","token_type":"mac","refresh_token":"rt"}`, "rt", true},
		"id token a number":           {200, `{"access_token":"at","token_type":"Bearer","id_token":5,"refresh_token":"rt"}`, "rt", true},
		"scope an array":              {200, `{"access_token":"at","token_type":"Bearer","scope":["openid"],"refresh_token":"rt"}`, "rt", true},
		"no access token":             {200, `{"token_type":"Bearer","refresh_token":"rt"}`, "rt", true},
		"no refresh token":            {200, `{"access_token":"at","token_type":"Bearer"}`, "", true},
		"a null refresh token":        {200, `{"refresh_token":null}`, "", true},
		"a refresh token number":      {200, `{"refresh_token":5}`, "", true},
		"a refresh token over 8 KiB":  {200, `{"refresh_token":"` + strings.Repeat("a", MaxRefreshTokenBytes+1) + `"}`, "", true},
		"a repeated refresh token":    {200, `{"refresh_token":"a","refresh_token":"b"}`, "", false},
		"not JSON":                    {200, `<html>`, "", false},
		"an answer over 64 KiB":       {200, big, "", false},
		"a refusal":                   {400, `{"error":"invalid_grant","refresh_token":"rt"}`, "", false},
		"another success status":      {201, `{"refresh_token":"rt"}`, "", false},
		"a refresh token of 8 KiB":    {200, `{"refresh_token":"` + strings.Repeat("a", MaxRefreshTokenBytes) + `"}`, strings.Repeat("a", MaxRefreshTokenBytes), true},
		"a 200 with an error member":  {200, `{"error":"server_error","refresh_token":"rt"}`, "rt", true},
		"an answer that is an array":  {200, `["rt"]`, "", false},
		"a refresh token object":      {200, `{"refresh_token":{"v":"rt"}}`, "", true},
		"an empty refresh token":      {200, `{"refresh_token":""}`, "", true},
		"invalid UTF-8 in the answer": {200, "{\"refresh_token\":\"rt\",\"x\":\"\xff\"}", "", false},
	} {
		got, answered := RotatedRefreshToken(tt.status, []byte(tt.body))
		if got != tt.want || answered != tt.answered {
			t.Errorf("%s: got %q answered %v, want %q answered %v", name, got, answered, tt.want, tt.answered)
		}
	}
}

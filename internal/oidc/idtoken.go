package oidc

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// The bounds of ID token validation.
const (
	// MaxIDTokenBytes is the longest ID token the broker reads.
	MaxIDTokenBytes = 16 << 10
	// MaxSubjectBytes is the longest sub the broker takes (OpenID Connect
	// Core section 2).
	MaxSubjectBytes = 255
	// ClockSkew is the tolerance of exp, iat and nbf.
	ClockSkew = 60 * time.Second
	// MaxLoginAge is how old the iat of an ID token may be at login.
	MaxLoginAge = 10 * time.Minute
)

// The refusals of VerifyIDToken. Each is a fixed text: none quotes the token,
// a claim or the nonce. A key that cannot be chosen is one of ErrKeyNotFound,
// ErrKeyAmbiguous and ErrKeyAlg (jwks.go), returned as they are.
var (
	// ErrIDToken is the parent of every refusal here.
	ErrIDToken = errors.New("oidc: ID token refused")

	ErrTokenTooLarge  = fmt.Errorf("%w: too large", ErrIDToken)
	ErrTokenMalformed = fmt.Errorf("%w: not a compact JWS with an allowed header", ErrIDToken)
	ErrTokenAlg       = fmt.Errorf("%w: signature algorithm not allowed", ErrIDToken)
	ErrTokenSignature = fmt.Errorf("%w: bad signature", ErrIDToken)
	ErrTokenPayload   = fmt.Errorf("%w: the payload is no JSON object", ErrIDToken)
	ErrTokenIssuer    = fmt.Errorf("%w: wrong issuer", ErrIDToken)
	ErrTokenAudience  = fmt.Errorf("%w: the audience is not this client alone", ErrIDToken)
	ErrTokenParty     = fmt.Errorf("%w: the authorized party is not this client", ErrIDToken)
	ErrTokenExpired   = fmt.Errorf("%w: expired or no exp", ErrIDToken)
	ErrTokenIssuedAt  = fmt.Errorf("%w: iat missing, in the future or too old", ErrIDToken)
	ErrTokenNotBefore = fmt.Errorf("%w: not valid yet", ErrIDToken)
	ErrTokenSubject   = fmt.Errorf("%w: sub missing or malformed", ErrIDToken)
	ErrTokenNonce     = fmt.Errorf("%w: wrong nonce", ErrIDToken)
)

// Expect is what an ID token must say.
type Expect struct {
	// Issuer is the configured issuer, compared byte for byte.
	Issuer string
	// ClientID is the broker's client id: the one audience of the token.
	ClientID string
	// CheckNonce makes Nonce count: the code flow sets it, the device flow
	// and the refresh leave it off (OpenID Connect Core section 12.2).
	CheckNonce bool
	// Nonce is the nonce the broker sent in the authorization request.
	Nonce string
	// Login makes the token's iat at most MaxLoginAge old.
	Login bool
	// Now is the time of the check (the current time when zero).
	Now time.Time
}

// VerifyIDToken validates an ID token (OpenID Connect Core 1.0 sections
// 3.1.3.7 and 12.2, RFC 8725) against the key set of its issuer, in this
// order: size, compact JWS with one signature and an allowed alg, typ absent
// or JWT, no crit; the signature, with the key of the header's kid; the
// payload as a JSON object; iss; aud holding the client id and nothing else;
// azp when present; exp, iat and nbf with ClockSkew; sub; the nonce when
// asked. It returns the claims. Every refusal is one of the errors above; an
// unknown key is ErrKeyNotFound, which a caller answers by fetching the set
// again once.
func VerifyIDToken(raw string, keys *KeySet, want Expect) (Claims, error) {
	if len(raw) > MaxIDTokenBytes {
		return Claims{}, ErrTokenTooLarge
	}
	if strings.Count(raw, ".") != 2 || strings.HasPrefix(raw, "{") {
		return Claims{}, ErrTokenMalformed
	}
	if err := checkHeader(raw); err != nil {
		return Claims{}, err
	}
	jws, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{jose.RS256, jose.ES256, jose.EdDSA})
	if err != nil || len(jws.Signatures) != 1 {
		return Claims{}, ErrTokenMalformed
	}
	header := jws.Signatures[0].Header
	key, err := keys.Key(header.KeyID, header.Algorithm)
	if err != nil {
		return Claims{}, err
	}
	payload, err := jws.Verify(key.Public)
	if err != nil {
		return Claims{}, ErrTokenSignature
	}
	obj, err := parseObject(payload)
	if err != nil {
		return Claims{}, ErrTokenPayload
	}
	claims := Claims{obj: obj}
	if want.Now.IsZero() {
		want.Now = time.Now()
	}
	if err := claims.check(want); err != nil {
		return Claims{}, err
	}
	return claims, nil
}

// checkHeader reads the protected header of a compact JWS on its own and
// refuses what the allowlist does not take before any key is looked at: an
// alg outside RS256, ES256 and EdDSA (none and every HS* included), a typ
// other than JWT, a crit header.
func checkHeader(raw string) error {
	head, rest, _ := strings.Cut(raw, ".")
	payload, sig, _ := strings.Cut(rest, ".")
	if head == "" || payload == "" {
		return ErrTokenMalformed
	}
	dec, err := base64.RawURLEncoding.DecodeString(head)
	if err != nil {
		return ErrTokenMalformed
	}
	hdr, err := parseObject(dec)
	if err != nil {
		return ErrTokenMalformed
	}
	alg, present, ok := hdr.str("alg")
	if !present || !ok || !AllowedAlg(alg) {
		return ErrTokenAlg
	}
	if typ, present, ok := hdr.str("typ"); !ok || present && !strings.EqualFold(typ, "JWT") {
		return ErrTokenMalformed
	}
	if _, there := hdr["crit"]; there || sig == "" {
		return ErrTokenMalformed
	}
	return nil
}

func (c Claims) check(want Expect) error {
	iss, present, ok := c.obj.str("iss")
	if !present || !ok || iss != want.Issuer {
		return ErrTokenIssuer
	}
	if err := c.checkAudience(want.ClientID); err != nil {
		return err
	}
	if azp, present, ok := c.obj.str("azp"); present && (!ok || azp != want.ClientID) {
		return ErrTokenParty
	}
	now := want.Now
	exp, present, ok := c.obj.number("exp")
	if !present || !ok || !now.Add(-ClockSkew).Before(exp) {
		return ErrTokenExpired
	}
	iat, present, ok := c.obj.number("iat")
	if !present || !ok || iat.After(now.Add(ClockSkew)) || want.Login && iat.Before(now.Add(-MaxLoginAge)) {
		return ErrTokenIssuedAt
	}
	if nbf, present, ok := c.obj.number("nbf"); present && (!ok || nbf.After(now.Add(ClockSkew))) {
		return ErrTokenNotBefore
	}
	sub, present, ok := c.obj.str("sub")
	if !present || !ok || sub == "" || len(sub) > MaxSubjectBytes || hasControl(sub) {
		return ErrTokenSubject
	}
	if want.CheckNonce {
		nonce, present, ok := c.obj.str("nonce")
		if want.Nonce == "" || !present || !ok ||
			subtle.ConstantTimeCompare([]byte(nonce), []byte(want.Nonce)) != 1 {
			return ErrTokenNonce
		}
	}
	return nil
}

// checkAudience requires aud (a string or an array of strings) to hold the
// client id and no other member: the broker trusts no audience but itself.
func (c Claims) checkAudience(clientID string) error {
	aud, present, ok := c.obj.strs("aud", true)
	if !present || !ok || len(aud) == 0 || clientID == "" {
		return ErrTokenAudience
	}
	for _, a := range aud {
		if a != clientID {
			return ErrTokenAudience
		}
	}
	return nil
}

func hasControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}

// number reads a NumericDate member (a JSON number of seconds, fractions
// allowed).
func (o object) number(name string) (t time.Time, present, ok bool) {
	raw, there := o[name]
	if !there || isNull(raw) {
		return time.Time{}, false, true
	}
	var f float64
	if err := json.Unmarshal(raw, &f); err != nil || math.IsNaN(f) || math.IsInf(f, 0) ||
		f < 0 || f > 1e12 {
		return time.Time{}, true, false
	}
	sec, frac := math.Modf(f)
	return time.Unix(int64(sec), int64(frac*1e9)), true, true
}

// Claims is the claim set of a validated ID token, or of a userinfo answer. It
// holds personal data: it prints as a fixed word in every formatting path.
type Claims struct {
	obj object
}

// ParseClaims reads a claim set that did not come with a signature (a
// userinfo answer): a JSON object of valid UTF-8 with no repeated member.
func ParseClaims(body []byte) (Claims, error) {
	obj, err := parseObject(body)
	if err != nil {
		return Claims{}, ErrTokenPayload
	}
	return Claims{obj: obj}, nil
}

// Format implements fmt.Formatter: a claim set never prints its members.
func (Claims) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, "oidc.Claims{redacted}") }

// Subject returns the sub claim, "" when there is none.
func (c Claims) Subject() string {
	s, _, _ := c.obj.str("sub")
	return s
}

// String reads a string claim. present is false for an absent claim and for
// null; ok is false when the claim is present and no string. A distributed or
// aggregated claim (_claim_names, _claim_sources) is not followed: one that is
// only there is absent.
func (c Claims) String(name string) (value string, present, ok bool) { return c.obj.str(name) }

// Strings reads a claim that is an array of strings, or one string (taken as a
// one-element list).
func (c Claims) Strings(name string) (values []string, present, ok bool) {
	return c.obj.strs(name, true)
}

// Bool reads a claim that is the JSON true or false: the string "true" is not
// a boolean.
func (c Claims) Bool(name string) (value, present, ok bool) { return c.obj.boolean(name) }

// Has reports whether the claim set holds a claim of that name that is not
// null.
func (c Claims) Has(name string) bool {
	raw, there := c.obj[name]
	return there && !isNull(raw)
}

// The address claims, which are one statement of the issuer: whether an
// address was verified is said of that address alone.
const (
	// ClaimEmail is the email address claim.
	ClaimEmail = "email"
	// ClaimEmailVerified says whether the issuer verified the email address.
	ClaimEmailVerified = "email_verified"
)

// Fill returns a copy of c in which every claim of names that c lacks is
// taken from other (a userinfo answer). No other claim of other is taken, and
// a claim c has is never replaced. email and email_verified are never mixed
// from the two sets: they come from other together when c has neither, and
// email_verified alone only when other names the same address as c. The
// caller has checked that both sets are of the same subject.
func (c Claims) Fill(other Claims, names []string) Claims {
	out := make(object, len(c.obj))
	for k, v := range c.obj {
		out[k] = v
	}
	email := c.emailFrom(other)
	for _, name := range names {
		if c.Has(name) {
			continue
		}
		if (name == ClaimEmail || name == ClaimEmailVerified) && !email {
			continue
		}
		if raw, there := other.obj[name]; there && !isNull(raw) {
			out[name] = raw
		}
	}
	return Claims{obj: out}
}

// emailFrom reports whether the address claims c lacks may be taken from
// other: c has neither of them, or c has the address and other names the same
// one.
func (c Claims) emailFrom(other Claims) bool {
	switch {
	case !c.Has(ClaimEmail) && !c.Has(ClaimEmailVerified):
		return true
	case c.Has(ClaimEmail) && !c.Has(ClaimEmailVerified):
		mine, _, ok := c.String(ClaimEmail)
		theirs, _, theirsOK := other.String(ClaimEmail)
		return ok && theirsOK && mine == theirs
	}
	return false
}

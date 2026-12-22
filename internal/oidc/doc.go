// Package oidc holds the protocol pieces of an OpenID Connect relying party
// that a broker puts behind its identity provider. It does no I/O and keeps
// no state: the issuer and endpoint rules, the discovery document, the key
// set of an issuer, the validation of an ID token, the claim accessors, the
// authorization request parameters, the scopes and the answer of a token
// endpoint. The identity provider and the broker wire them to the network and
// to their stores.
//
//   - issuer.go: ValidIssuer, DiscoveryURL and ValidEndpoint.
//   - discovery.go: Discovery and ParseDiscovery (OpenID Connect Discovery 1.0
//     sections 3 and 4).
//   - jwks.go: KeySet and ParseJWKS (RFC 7517, 7518 and 8037) with the
//     algorithm allowlist of RFC 8725.
//   - idtoken.go: VerifyIDToken (OpenID Connect Core 1.0 section 3.1.3.7) and
//     Claims.
//   - params.go: ParseAuthParams, ParseScopes, Scopes and ConsentPrompt.
//   - token.go: ParseTokenAnswer (RFC 6749 sections 5.1 and 5.2, RFC 8628
//     section 3.5) and RotatedRefreshToken.
//
// No function here quotes its input in an error: a value may hold a token, a
// code, a nonce or a claim, and an error text is fixed. A token answer and a
// claim set print as a fixed word in every formatting path.
package oidc

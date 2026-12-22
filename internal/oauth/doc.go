// Package oauth holds the protocol pieces of the OAuth 2.1 facade that a
// broker puts in front of its remote MCP endpoint. It does no I/O and keeps
// no state: the parsers and checks of every endpoint (redirect URIs, PKCE,
// resource, scope, client names, the requests), the metadata documents, the
// error shapes, the rules of a client ID metadata document and the redirect
// building. The broker wires them to its store, its identity provider and the
// network.
//
//   - errors.go: Error, the error codes and AppendQuery.
//   - metadata.go: the protected resource metadata (RFC 9728) and the
//     authorization server metadata (RFC 8414).
//   - redirect.go: ValidateRedirectURI and MatchRedirect (RFC 8252 section 7.3).
//   - pkce.go: the S256 challenge (RFC 7636).
//   - resource.go: the public URL and the canonical resource (RFC 8707).
//   - request.go: the parsers of the registration, the authorization, the
//     token and the revocation request, the scope syntax, client names.
//   - cimd.go: client ID metadata documents.
//   - pages.go: the templates of the sign-in pages (pages/*.tmpl, embedded),
//     Render and SetPageHeaders.
//
// No function here quotes its input in an error: a value may hold a code, a
// token or a verifier, and an error text is fixed.
package oauth

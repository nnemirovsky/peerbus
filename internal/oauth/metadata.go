package oauth

import (
	"encoding/json"

	"github.com/nnemirovsky/peerbus/internal/wire"
)

// ResourceName is the name the protected resource metadata gives the broker.
const ResourceName = "peerbus"

// ProtectedResource is the protected resource metadata document of RFC 9728
// for the remote MCP endpoint.
type ProtectedResource struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers"`
	BearerMethodsSupported []string `json:"bearer_methods_supported"`
	ScopesSupported        []string `json:"scopes_supported"`
	ResourceName           string   `json:"resource_name"`
}

// NewProtectedResource returns the metadata of the resource of a broker whose
// public URL (the issuer) is publicURL, as ValidPublicURL returns it.
func NewProtectedResource(publicURL string) ProtectedResource {
	return ProtectedResource{
		Resource:               Resource(publicURL),
		AuthorizationServers:   []string{publicURL},
		BearerMethodsSupported: []string{"header"},
		ScopesSupported:        []string{ScopeBus},
		ResourceName:           ResourceName,
	}
}

// JSON returns the document as JSON.
func (p ProtectedResource) JSON() []byte { return mustJSON(p) }

// AuthorizationServer is the authorization server metadata document of RFC
// 8414, with the members of RFC 9207 and of the client ID metadata document
// draft that the facade needs.
type AuthorizationServer struct {
	Issuer                                     string   `json:"issuer"`
	AuthorizationEndpoint                      string   `json:"authorization_endpoint"`
	TokenEndpoint                              string   `json:"token_endpoint"`
	RegistrationEndpoint                       string   `json:"registration_endpoint"`
	RevocationEndpoint                         string   `json:"revocation_endpoint"`
	ScopesSupported                            []string `json:"scopes_supported"`
	ResponseTypesSupported                     []string `json:"response_types_supported"`
	ResponseModesSupported                     []string `json:"response_modes_supported"`
	GrantTypesSupported                        []string `json:"grant_types_supported"`
	TokenEndpointAuthMethodsSupported          []string `json:"token_endpoint_auth_methods_supported"`
	RevocationEndpointAuthMethodsSupported     []string `json:"revocation_endpoint_auth_methods_supported"`
	CodeChallengeMethodsSupported              []string `json:"code_challenge_methods_supported"`
	ClientIDMetadataDocumentSupported          bool     `json:"client_id_metadata_document_supported"`
	AuthorizationResponseIssParameterSupported bool     `json:"authorization_response_iss_parameter_supported"`
}

// NewAuthorizationServer returns the metadata of the broker whose public URL
// (the issuer) is publicURL, as ValidPublicURL returns it. cimd says whether
// the broker takes client ID metadata documents.
func NewAuthorizationServer(publicURL string, cimd bool) AuthorizationServer {
	return AuthorizationServer{
		Issuer:                                     publicURL,
		AuthorizationEndpoint:                      publicURL + wire.PathOAuthAuthorize,
		TokenEndpoint:                              publicURL + wire.PathOAuthToken,
		RegistrationEndpoint:                       publicURL + wire.PathOAuthRegister,
		RevocationEndpoint:                         publicURL + wire.PathOAuthRevoke,
		ScopesSupported:                            []string{ScopeBus},
		ResponseTypesSupported:                     []string{ResponseTypeCode},
		ResponseModesSupported:                     []string{ResponseModeQuery},
		GrantTypesSupported:                        []string{GrantAuthorizationCode, GrantRefreshToken},
		TokenEndpointAuthMethodsSupported:          []string{AuthMethodNone},
		RevocationEndpointAuthMethodsSupported:     []string{AuthMethodNone},
		CodeChallengeMethodsSupported:              []string{MethodS256},
		ClientIDMetadataDocumentSupported:          cimd,
		AuthorizationResponseIssParameterSupported: true,
	}
}

// JSON returns the document as JSON.
func (a AuthorizationServer) JSON() []byte { return mustJSON(a) }

// PRMURL returns the address of the protected resource metadata that the 401
// challenge of the MCP endpoint names: under the public URL.
func PRMURL(publicURL string) string { return publicURL + wire.PathPRM }

// mustJSON marshals a document of strings, string lists and booleans, which
// cannot fail.
func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic("oauth: " + err.Error())
	}
	return b
}

package broker

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// ownerPrefix starts the token_hash of a webhook row whose owner is a grant
// of the OAuth facade: "oauth:<grant id>". An access token lives an hour and
// a webhook does not, so such a webhook is bound to the grant.
const ownerPrefix = "oauth:"

// errFacadeOnly is the refusal of a facade token at /v2.
func errFacadeOnly() error {
	return wire.Unauthorized("this token was issued for the remote MCP (" + wire.PathMCP +
		") only: use a login token here")
}

// authenticateMCP is Authenticate for /mcp: a login token is checked as
// there, and with the facade on so is an access token of a grant. A refresh
// token, a token that is unknown and any token with the facade off is
// "unauthorized".
func (s *Service) authenticateMCP(ctx context.Context, bearer string) (Caller, error) {
	if err := ctx.Err(); err != nil {
		return Caller{}, fmt.Errorf("authenticate: %w", err)
	}
	if bearer == "" {
		return Caller{}, wire.Unauthorized("a bearer token is required")
	}
	hash := identity.HashToken(bearer)
	if _, err := s.store.LookupToken(hash); !errors.Is(err, store.ErrUnknownToken) {
		// A login token, or a failure that authenticate reports.
		return s.authenticate(hash)
	}
	if !s.cfg.OAuthEnabled() {
		return Caller{}, wire.Unauthorized("unknown token")
	}
	return s.authenticateFacade(hash)
}

// authenticateFacade returns the caller behind an access token of a grant:
// the token is an access token, not revoked and not expired, and its grant is
// usable (grantUsable).
func (s *Service) authenticateFacade(hash string) (Caller, error) {
	token, grant, err := s.store.LookupFacadeToken(hash)
	if errors.Is(err, store.ErrUnknownToken) {
		return Caller{}, wire.Unauthorized("unknown token")
	}
	if err != nil {
		return Caller{}, fmt.Errorf("authenticate: %w", err)
	}
	if token.Kind != store.KindAccess {
		return Caller{}, wire.Unauthorized("unknown token")
	}
	if !token.Revoked.IsZero() {
		return Caller{}, wire.Unauthorized("the token was revoked")
	}
	if token.Expired(s.now()) {
		return Caller{}, wire.Unauthorized("the token has expired")
	}
	if err := s.grantUsable(grant); err != nil {
		return Caller{}, err
	}
	return Caller{Login: grant.Login, TokenHash: hash, Grant: grant.ID}, nil
}

// isFacadeToken reports whether hash is a token of the facade, for the
// message /v2 gives it.
func (s *Service) isFacadeToken(hash string) bool {
	if !s.cfg.OAuthEnabled() {
		return false
	}
	_, _, err := s.store.LookupFacadeToken(hash)
	return err == nil
}

// recheckGrant is recheck for a caller of a grant: an access token is
// checked again as authenticateMCP checks it, and the owner of a webhook
// (a TokenHash of "oauth:<grant id>") by its grant alone.
func (s *Service) recheckGrant(caller Caller) error {
	var login string
	if strings.HasPrefix(caller.TokenHash, ownerPrefix) {
		grant, err := s.store.GetGrant(caller.Grant)
		if errors.Is(err, store.ErrUnknownGrant) {
			return wire.Unauthorized("the grant is gone")
		}
		if err != nil {
			return fmt.Errorf("recheck: %w", err)
		}
		if err := s.grantUsable(grant); err != nil {
			return err
		}
		login = grant.Login
	} else {
		again, err := s.authenticateFacade(caller.TokenHash)
		if err != nil {
			return err
		}
		if again.Grant != caller.Grant {
			return wire.Unauthorized("the token belongs to another grant now: sign in again")
		}
		login = again.Login
	}
	if login != caller.Login {
		return wire.Unauthorized("the token belongs to another login now: log in again")
	}
	return nil
}

// ownerHash is what a webhook row stores as its token_hash for the caller.
func ownerHash(c Caller) string {
	if c.Grant != "" {
		return ownerPrefix + c.Grant
	}
	return c.TokenHash
}

// ownerOf turns the stored token_hash of a webhook row into the owner that
// is held for it: "oauth:<grant id>" is the grant, anything else a login
// token.
func ownerOf(row store.Webhook) Caller {
	if grant, ok := strings.CutPrefix(row.TokenHash, ownerPrefix); ok {
		return Caller{Login: row.Login, TokenHash: row.TokenHash, Grant: grant}
	}
	return Caller{Login: row.Login, TokenHash: row.TokenHash}
}

package broker

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/store"
)

// membershipChecker is the part of an identity provider that can ask again
// whether the logins it admitted through an org are still members of an
// allowed org. The GitHub provider has it.
type membershipChecker interface {
	Recheck(ctx context.Context, identities []identity.Identity) (confirmed, revoke []identity.Identity, err error)
}

// Sweep applies the retention rules once, with now as the current time. In
// this order it drops the expired pending authorizations, browser logins and
// sign-ins at the issuer, which live in memory, and deletes:
//
//   - the messages that are older than the retention;
//   - the topics that have no message left, no subscriber and no post or
//     subscribe inside the retention (audit event topic_delete);
//   - the sessions that were not used for the session lifetime, each with
//     its cursors and its inbox (audit event session_delete with the reason
//     "expired"); an event stream that follows such a session ends with the
//     error "unknown_session";
//   - the tokens that have expired, and the ones revoked more than a day
//     ago;
//   - the OAuth rows that ended (see store.PruneOAuth), after it revokes the
//     grants pasted from a login token that is gone or revoked (audit event
//     oauth_revoke with the reason "parent_gone"), and the cached client
//     metadata documents that are no longer fresh.
//
// A step that fails does not stop the steps behind it. The error joins the
// failures.
func (s *Service) Sweep(now time.Time) error {
	var errs []error
	s.pending.sweep(now)
	s.browsers.sweep(now)
	s.upstream.sweep(now)

	messages, err := s.store.PruneMessages(now.Add(-s.cfg.Retention))
	if err != nil {
		errs = append(errs, fmt.Errorf("sweep: %w", err))
	}

	topics, err := s.store.PruneTopics(now.Add(-s.cfg.Retention))
	if err != nil {
		errs = append(errs, fmt.Errorf("sweep: %w", err))
	}
	for _, topic := range topics {
		s.auditEvent(topicDeleteEvent{Topic: topic})
	}

	sessions, err := s.store.PruneSessions(now.Add(-s.cfg.SessionTTL))
	if err != nil {
		errs = append(errs, fmt.Errorf("sweep: %w", err))
	}
	for _, d := range sessions {
		s.auditEvent(sessionDeleteEvent{Session: d.Peer(), Reason: reasonExpired})
		s.closeSession(d, unknownSession(d.Name))
	}

	tokens, err := s.store.PruneTokens(now)
	if err != nil {
		errs = append(errs, fmt.Errorf("sweep: %w", err))
	}

	s.cimd.cache.prune(now)
	pruned, err := s.store.PruneOAuth(now)
	if err != nil {
		errs = append(errs, fmt.Errorf("sweep: %w", err))
	}
	for _, g := range pruned.Orphaned {
		s.auditGrantRevoked(g, store.RevokedParentGone)
	}

	refresh, err := s.store.PruneRefresh(now)
	if err != nil {
		errs = append(errs, fmt.Errorf("sweep: %w", err))
	}

	if oauthRows := pruned.Codes + pruned.Grants + pruned.Tokens + pruned.Clients; oauthRows > 0 {
		s.log.Info("oauth sweep", "codes", pruned.Codes, "grants", pruned.Grants,
			"tokens", pruned.Tokens, "clients", pruned.Clients)
	}
	if messages+len(topics)+len(sessions)+tokens+refresh > 0 {
		s.log.Info("retention sweep", "messages", messages, "topics", len(topics),
			"sessions", len(sessions), "tokens", tokens, "refresh_tokens", refresh)
	}
	return errors.Join(errs...)
}

// RecheckMembership asks the identity provider whether the logins it
// admitted through an org are still members of an allowed org.
//
// A login that left every allowed org loses its tokens (audit event
// token_revoke with the reason "left_org"), so its event streams end within
// one keep-alive interval. So does a login that is a member under the same
// name and is another account by now: the provider compares the account with
// the one that was admitted. A login that is still a member gets the time of
// the check recorded, with the org it is in now. An answer that decides
// nothing (the provider's API fails or refuses the org token) is logged as a
// warning and changes nothing: nobody loses access because the API is down.
//
// Only a provider that can ask again takes part: the GitHub provider with an
// org token. For any other provider RecheckMembership does nothing. The
// error is a failure of the store.
func (s *Service) RecheckMembership(ctx context.Context) error {
	_, err := s.recheckMembership(ctx)
	return err
}

// recheckMembership is RecheckMembership. It also reports whether the
// provider can ask again at all.
func (s *Service) recheckMembership(ctx context.Context) (supported bool, err error) {
	checker, ok := s.provider.(membershipChecker)
	if !ok {
		return false, nil
	}
	rows, err := s.store.ListIdentities(s.provider.Name())
	if err != nil {
		return true, fmt.Errorf("membership re-check: %w", err)
	}
	identities := make([]identity.Identity, 0, len(rows))
	for _, row := range rows {
		identities = append(identities, providerIdentity(row))
	}

	confirmed, revoke, warning := checker.Recheck(ctx, identities)
	if errors.Is(warning, identity.ErrUnsupported) {
		return false, nil
	}
	if warning != nil {
		s.log.Warn("membership re-check: some answers decided nothing, the logins they concern keep their access",
			"err", warning)
	}

	var errs []error
	now := s.now()
	// Each entry is applied to the account it was decided about: the store
	// changes a login only while the identity that was checked still holds
	// it. The provider asked without any hold, so a login can have changed
	// hands (Service.admit) since the list was read; the new holder is then
	// neither confirmed nor revoked by what was found out about the former
	// one, and the entry has nothing to do (ErrUnknownIdentity), as for a
	// login that was deleted.
	for _, id := range confirmed {
		err := s.store.SetIdentityChecked(storeIdentity(id), now)
		if err != nil && !errors.Is(err, store.ErrUnknownIdentity) {
			errs = append(errs, fmt.Errorf("membership re-check: %w", err))
		}
	}
	for _, id := range revoke {
		result, err := s.store.RevokeTokensOf(storeIdentity(id), store.RevokedLeftOrg, "")
		if errors.Is(err, store.ErrUnknownIdentity) {
			continue
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("membership re-check: %w", err))
			continue
		}
		// The login stays in the list until it logs in again, so it comes
		// back on every re-check; only the one that revoked something is an
		// event.
		if revoked := result.Tokens; revoked > 0 {
			s.auditEvent(tokenRevokeEvent{Login: id.Login, Reason: reasonLeftOrg})
			s.log.Info("tokens revoked", "login", id.Login, "reason", reasonLeftOrg, "tokens", revoked)
		}
		if result.Grants > 0 {
			s.auditEvent(oauthRevokeEvent{Login: id.Login, Reason: reasonLeftOrg, Grants: result.Grants})
			s.log.Info("oauth grants revoked", "login", id.Login, "reason", reasonLeftOrg, "grants", result.Grants)
		}
	}
	return true, errors.Join(errs...)
}

// RunBackground does the periodic work of a broker until ctx is done: a
// retention sweep once per sweep interval and, with a provider that can ask
// again, a membership re-check once per re-check interval (GitHub) or an OIDC
// re-check once per OIDC interval (RecheckRefresh). It also runs the
// webhook workers of the sessions that have an active webhook (see
// deliverer.go): they start with it and are cancelled and waited for, at most
// for the time of a POST plus a second, when ctx is done. It blocks, so a
// broker runs it in a goroutine of its own and waits for it before it closes
// the store.
func (s *Service) RunBackground(ctx context.Context) {
	s.hub.run(ctx)
	defer func() {
		if !s.hub.stop(s.deliver.postTimeout + time.Second) {
			s.log.Warn("webhook workers did not stop in time")
		}
	}()
	sweep := time.NewTicker(s.cfg.sweepInterval)
	defer sweep.Stop()
	var recheck <-chan time.Time
	if _, ok := s.provider.(membershipChecker); ok {
		ticker := time.NewTicker(s.cfg.GitHubRecheck)
		defer ticker.Stop()
		recheck = ticker.C
	}
	var oidcRecheck <-chan time.Time
	if s.ticksOIDCRecheck() {
		ticker := time.NewTicker(s.cfg.OIDCRecheck)
		defer ticker.Stop()
		oidcRecheck = ticker.C
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-oidcRecheck:
			if err := s.RecheckRefresh(ctx); err != nil && ctx.Err() == nil {
				s.log.Error("oidc re-check failed", "err", err)
			}
		case <-sweep.C:
			if err := s.Sweep(s.now()); err != nil {
				s.log.Error("retention sweep failed", "err", err)
			}
		case <-recheck:
			supported, err := s.recheckMembership(ctx)
			if err != nil {
				s.log.Error("membership re-check failed", "err", err)
			}
			if !supported {
				// No org token: there is nothing to ask, now or later.
				recheck = nil
			}
		}
	}
}

// ticksOIDCRecheck reports whether RunBackground runs the OIDC re-check: for
// a provider that re-checks refresh tokens, while the re-check is on.
func (s *Service) ticksOIDCRecheck() bool {
	_, ok := s.provider.(identity.RefreshChecker)
	return ok && s.cfg.OIDCRecheckOn()
}

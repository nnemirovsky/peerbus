# The OIDC identity provider

A broker runs exactly one identity provider. Besides `static` and `github`
there is `oidc`, for any OpenID Connect issuer: a self-hosted identity server,
a hosted workspace or directory. This guide is for the operator. The protocol
side is section 12 of [`../wire-protocol.md`](../wire-protocol.md), the
security properties are in the README's "The OIDC provider", and the client
commands are in [`cli.md`](cli.md#login-and-identity).

In this guide the issuer is `https://idp.example`, the broker is
`https://broker.example` and the people are `alice` and `bob`.

## What you get

- People log in with `peerbus login`. With an issuer that has a device
  authorization endpoint it works from any terminal, as on a GitHub broker. An
  issuer without one is served by the browser login (`peerbus login --browser`).
- The MCP sign-in page of the OAuth facade offers "Sign in at idp.example".
- Access is admitted by user, by group (a claim of the ID token) or by email
  domain, and each admission is re-checked at the issuer with a stored refresh
  token, so an account that is disabled there loses its access here.

## 1. Register the client at the issuer

Create one client (an application) for the broker and note its client id.

| Setting | Value |
| --- | --- |
| redirect URI | `https://broker.example/oidc/callback`. It is `<PEERBUS_PUBLIC_URL>/oidc/callback`, so the broker needs `PEERBUS_PUBLIC_URL` for the browser login and the facade sign-in. A path in the public URL is part of it |
| device grant | on when the issuer offers it (`urn:ietf:params:oauth:grant-type:device_code`): then `peerbus login` needs no browser on the machine that runs it |
| refresh tokens | on: the re-check needs them (see "Scopes and refresh tokens") |
| client type | confidential or public. A secret goes into `PEERBUS_OIDC_CLIENT_SECRET` and is sent with `client_secret_basic` (or `client_secret_post` when the issuer lists only that). Without it the client is public and sends only its id. PKCE `S256` is used for every code exchange either way. The device flow has no PKCE: an issuer set to require it for this client may refuse device logins (`invalid_request` in the broker log) |

The broker reads `https://idp.example/.well-known/openid-configuration` at
start. The `issuer` member must equal `PEERBUS_OIDC_ISSUER` byte for byte (a
trailing slash included), and the document must offer `code`, an `RS256`,
`ES256` or `EdDSA` signing algorithm and a subject type. A document that
cannot be used ends `serve` with exit 2. An issuer that cannot be reached for
30 seconds (a transport error, a 5xx, a 408 or a 429 each time) ends it with exit 1, so a supervisor starts it again. A changed
endpoint at the issuer needs a restart of the broker, because the document is
read once.

A broker with neither login path does not start: an issuer without a device
endpoint needs `PEERBUS_PUBLIC_URL` (and a document that does not list
`code_challenge_methods_supported` without `S256`).

## 2. Configure the broker

```sh
export PEERBUS_OIDC_ISSUER=https://idp.example
export PEERBUS_OIDC_CLIENT_ID=<client id>
export PEERBUS_OIDC_CLIENT_SECRET=<secret>             # confidential client only
export PEERBUS_OIDC_ALLOWED_GROUPS=eng                 # and/or _USERS, _DOMAINS
export PEERBUS_OIDC_KEY=$(head -c 32 /dev/urandom | base64)
export PEERBUS_PUBLIC_URL=https://broker.example
peerbus serve
```

Keep `PEERBUS_OIDC_KEY`: it seals the stored refresh tokens. At least one of
the allowed users, groups and domains is required. The full list of variables
is in the README, "Broker configuration". The three providers are chosen by
`PEERBUS_STATIC_TOKENS`, `PEERBUS_GITHUB_CLIENT_ID` and `PEERBUS_OIDC_ISSUER`:
more than one, or none, is fatal. A variable of another provider on an OIDC
broker is named in a start warning and ignored, so a shared environment file
keeps working.

## 3. Scopes and refresh tokens

The broker asks for `openid`, then `profile` and `email` (change them with
`PEERBUS_OIDC_SCOPES`, comma separated), and `offline_access` while the
re-check is on and the issuer lists it in `scopes_supported` (or lists no
scopes). With `offline_access` the code flow also sends `prompt=consent`,
because an issuer may ignore the scope without it, unless
`PEERBUS_OIDC_AUTH_PARAMS` sets `prompt` itself.

Some issuers grant offline access through a parameter of their own instead of
the scope. Put it in `PEERBUS_OIDC_AUTH_PARAMS` as a query string, together
with `prompt=consent`, for example `access_type=offline&prompt=consent`: the
broker adds `prompt=consent` only with the `offline_access` scope, and an
issuer of this kind sends a refresh token only at the first consent, so without
it a user's second browser login has no refresh token and is refused while the
re-check is on. The broker refuses a value that does not parse and a
name it sets itself (`response_type`, `client_id`, `redirect_uri`, `scope`,
`state`, `nonce`, `code_challenge`, `code_challenge_method`, `response_mode`,
`request`, `request_uri`). The device flow has no `prompt`: whether an issuer
grants offline access to a device login is its own rule, so check that a
device login ends with a refresh token at your issuer.

### A login refused for a missing refresh token

While the re-check is on, a login whose token answer has no refresh token is
refused, because its access could never be re-checked. The user sees the usual
"not allowed" answer. The broker log names the cause: the `offline_access`
scope, or the issuer's own parameter in `PEERBUS_OIDC_AUTH_PARAMS`. `serve`
warns at start when the browser login is on, the issuer's `scopes_supported`
lacks `offline_access` and `PEERBUS_OIDC_AUTH_PARAMS` is unset. Fix the client or the parameters at
the issuer, and have the user log in again.

## 4. Who is admitted

The broker checks, in this order, at login:

1. every pinned claim (`PEERBUS_OIDC_REQUIRED_CLAIMS`, `claim=value`) is a
   string equal to its value;
2. a login in `PEERBUS_OIDC_DENIED_USERS` is refused;
3. a login in `PEERBUS_OIDC_ALLOWED_USERS` is admitted (`via: user`);
4. the first group of `PEERBUS_OIDC_ALLOWED_GROUPS` (in the order you wrote
   them) that the groups claim holds is admitted (`via: group:<name>`);
5. the first domain of `PEERBUS_OIDC_ALLOWED_DOMAINS` that equals the domain of
   `email`, with `email_verified` the JSON `true`, is admitted
   (`via: domain:<name>`);
6. anyone else is refused.

Group names are compared exactly (case matters), spelled as the claim spells
them. Domains are lowercase ASCII (punycode for others) and are compared with
the lowercased domain of the `email` claim (a subdomain does not match).

**Groups claim.** The claim named by `PEERBUS_OIDC_GROUPS_CLAIM` (default
`groups`) is an array of strings, or one string. Make the issuer put it into
the ID token. When the ID token lacks a claim the decision needs, and the
issuer has a `userinfo_endpoint`, the broker asks it with the access token of
the same answer and takes only the claims the ID token lacks. `email` and
`email_verified` are never mixed: they come from the userinfo answer together
when the ID token has neither, and `email_verified` alone only when the answer
names the same address as the ID token. Distributed
claims (`_claim_names`, `_claim_sources`, which an issuer uses when a user has
very many groups) are not followed: such a claim counts as absent.

**The tenant pin.** On an issuer shared by many tenants any account that has
verified an address in your domain passes the domain rule, and a group name can
exist in every tenant. Pin the tenant with a claim of the ID token, for
example `PEERBUS_OIDC_REQUIRED_CLAIMS=tid=<your tenant id>`. The pin applies at
every login and re-check. Domain admission trusts the issuer's `email_verified`,
so on a shared issuer never use it without a pin.

**Denied users** are refused at login and on every request. This is a
temporary refusal that lifts with the list, not a revocation.

## 5. The login name

The login is a claim of the ID token: `PEERBUS_OIDC_LOGIN_CLAIM`, default
`preferred_username`. It is lowercased and must pass the login rule: 1 to
39 letters, digits, hyphens, dots and underscores, the first no dot or
underscore. It is validated and never rewritten: a user whose claim holds an
address or a `+` is refused, and the broker log names the claim and (shown
safely) its value, so you can choose another claim. Clients up to version 0.4.0
drop messages from a login with a dot or an underscore, so upgrade every client
before such a user logs in.

For an issuer that names users only by address, `PEERBUS_OIDC_LOGIN_CLAIM=email-local`
takes the part of a verified `email` before the `@`, only for the one domain
in `PEERBUS_OIDC_ALLOWED_DOMAINS` (exactly one is required), and refuses it
unless that part passes the login rule as it is.

**Pick a claim that is unique and that users cannot edit.** OpenID Connect
does not promise that `preferred_username` is unique, and some issuers let
users change it. A user who could set it to `alice` would otherwise take the
name of another account. So the broker never hands a name over at login: an
account of the issuer that asks for a name that another account of the same
issuer holds is refused (`not_allowed`, the log says why). The name is released
in two ways:

- the operator runs `peerbus token revoke --login alice --db PATH`, which now
  also deletes the stored refresh token and releases the name;
- a re-check finds that the issuer no longer gives the holder that name (a
  rename, reason `account_changed`).

The next login of another account then takes the name over: the former
holder's sessions and inbox are deleted in the same step, as for a GitHub
rename. A disabled or ungrouped account (`issuer_refused`, `policy_denied`)
still owns its name until the operator releases it.

## 6. The re-check

Every `PEERBUS_OIDC_RECHECK` (default `1h`) the broker uses each stored
refresh token at the issuer, one login after the other, holding nothing, and
reads the new ID token again. It revokes the tokens and OAuth grants of a login
only on a definitive answer:

| Answer | Result |
| --- | --- |
| the issuer refuses the refresh token (`invalid_grant`) | revoked, `issuer_refused` |
| another `sub`, or the login claim present with another login | revoked, `account_changed` (the name is released) |
| a pinned claim present with another value, or the present claims admit through no allowed user, group or domain | revoked, `policy_denied` |
| the same account and still admitted | confirmed: the `via` is updated and the rotated refresh token is stored |
| no allowed group, user or domain admits, and the groups claim is absent although an earlier re-check of the same login carried it | revoked, `policy_denied`: the account is in no group any more |
| any other claim the decision needs is absent, an ID token that fails validation, a network error, `429`, `5xx`, `invalid_client` or any other answer | decides nothing: logged, nothing revoked |

An absent groups claim has two meanings. Some issuers leave groups out of every
refreshed ID token, and some leave the claim out for a user who is in no group.
The broker tells them apart by what the issuer did before: once a re-check of a
login carried the claim, a later answer without it revokes. An answer proves
nothing when the userinfo endpoint was needed and gave no usable answer, or
when the issuer gives the claim as a reference (`_claim_names`). Until a re-check
of a login carried the claim, its absence revokes nothing, and the group `via`
is checked on every request against your lists as before. So a user who leaves
the last group between the login and the first re-check keeps access at an
issuer that omits the empty claim: disable the account there, or run
`peerbus token revoke --login`. A new login starts over.

The issuer's session and refresh-token limits must outlive the interval. An
idle limit shorter than `PEERBUS_OIDC_RECHECK` makes the issuer answer
`invalid_grant` for a user who did nothing wrong, and that revokes. Set the
offline session idle and maximum lifetimes at the issuer well above the
interval (days, with the default hour). The broker prunes the stored token of
a login that has no live token, grant or unused code, so it does not keep the
issuer's session alive for nobody.

### A stalled re-check

If a refresh request gets no answer (a timeout) on an issuer that rotates
refresh tokens, the issuer may have rotated the token that the broker then
never saw. The next `invalid_grant` for that login is therefore not trusted:
the login is marked stalled, the issuer is not asked again, the broker warns
every round, and `peerbus token list` shows it. The login keeps its access, now
unchecked by the issuer. If the user does not log in again within 24 hours, its
tokens and grants end with the reason `recheck_stalled` (the name is not
released). A new login writes a fresh row and clears the stall.

### Rotating the key

`PEERBUS_OIDC_KEY` seals the refresh tokens (AES-256-GCM, bound to the
generation, provider and account). A broker started with another key cannot
open the stored tokens: those logins are not re-checked until they log in
again, and the broker warns at start and in every round with the count.
Nothing is revoked for a local key problem. Keep the key in the same secret
store as the rest of the broker's secrets, and give it a value of its own, not
the one of `PEERBUS_WEBHOOK_KEY`.

### The issuer's signing keys

The broker keeps the issuer's JWKS and follows rotation: a token whose `kid`
is unknown makes it fetch the set again, at most once a minute. A new key is
therefore followed within a minute of the first token signed with it, and the
old set is kept while the issuer's key endpoint is down.

### The re-check off

`PEERBUS_OIDC_RECHECK=off` stores no refresh token and needs no key (a set
`PEERBUS_OIDC_KEY` is ignored with a warning). It requires `PEERBUS_TOKEN_TTL`
(fatal without it), because the token lifetime is then the only bound on the
access of an account that the issuer disabled. `serve` warns about that.

## 7. Static keys

`PEERBUS_STATIC_KEYS` (the SSH public keys the broker checks signatures
against, `login=<type> <base64> [comment];...`) works on an OIDC broker, and
only for the broker's own `sig_check`. Its syntax is checked and there is no
login list to compare it with. Receivers never take keys from the broker: on an
OIDC broker a client uses its pins only (`peerbus key pin`), and `status` says
so.

## 8. What `serve` logs at start

```
broker ready database=... provider=oidc
oidc issuer=https://idp.example device_flow=true browser_login=true login_claim=preferred_username callback=https://broker.example/oidc/callback
oidc re-check on every=1h0m0s
```

`callback` appears only when the browser login is on: it is the address to
register at the issuer. Warnings name settings, never values: the re-check
off, `PEERBUS_OIDC_KEY` set while it is off, stored tokens that do not open
with the key (a count), the browser login off because the issuer lists
`code_challenge_methods_supported` without `S256`, and the browser login and
the re-check both on while the issuer's `scopes_supported` lacks
`offline_access` and `PEERBUS_OIDC_AUTH_PARAMS` is unset.

## 9. Changing the issuer

A broker that starts with another `PEERBUS_OIDC_ISSUER` refuses the tokens and
grants of the first issuer's accounts (`unauthorized`, "issued under another
identity provider") without revoking anything, and the webhooks of those
logins show `other_issuer` and are not delivered. Running the first issuer
again brings them back. A login of the new issuer under a name that the old
issuer's account holds takes it over (the operator changed the issuer), with
the sessions and inbox of the former holder deleted.

## Known limits

The README lists them under "Known limits": discovery at start, one refresh
token per login, distributed claims, the single `email-local` domain and the
stalled re-check among them.

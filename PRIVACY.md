# Privacy policy

peerbus runs on machines you control: one broker you operate, and a CLI or an adapter next to each agent. The project operates no server and peerbus collects no telemetry. Nothing is sent to the author or to any third party.

The one outside service the software can contact is GitHub, and only when you configure the GitHub identity provider. The broker then calls GitHub (or the GitHub Enterprise address you set) during a login and during the scheduled membership check.

## What it reads

- **Broker:** its settings from `PEERBUS_*` variables (listen address, database path, the static token list or the GitHub client id and allowlists, limits), and the requests clients send it. It never reads the HMAC secret.
- **CLI and adapters:** their settings from `PEERBUS_CONFIG_DIR`, `PEERBUS_URL`, `PEERBUS_TOKEN`, `PEERBUS_HMAC_SECRET` and `PEERBUS_SESSION`, the stored login, the arguments of the `bus_*` tools the agent calls, and the messages the broker delivers.

## What it writes

- **Broker:** one SQLite database at `PEERBUS_DB` (default `peerbus.db`, `/data/peerbus.db` in the compose setup). It holds:
  - identities (login, provider, GitHub account id, how the login was admitted, timestamps);
  - hashes of login tokens (SHA-256, never the token itself);
  - sessions, topics and subscriptions with their read positions;
  - every message in full (payload text, signature, who sent it, when it arrived);
  - an audit chain with one row per login, token revocation, session and topic change, post, delivery and acknowledgement. A post row records the message id, log, sender and a hash of the payload, not the body.

  The broker removes messages older than `PEERBUS_RETENTION` (default 720 hours), empty unused topics, and sessions inactive for `PEERBUS_SESSION_TTL` (default 720 hours). Audit rows are kept until you delete the database. The broker logs logins, session names and topic names to stderr, never bodies, tokens or secrets.
- **CLI:** in the config directory, `credentials.json` (broker address, login token, login name, the HMAC secret if you stored one) and `sessions.json` (directory to session bindings), both readable by you only (mode 0600), plus a pending device-flow login while one is in progress.
- **Adapters:** no files of their own. The seen-id cache that drops duplicates lives in memory. They log connection events to stderr.

## Where it sends data

- **The CLI and the adapters** send their token, the session name and the messages you send to the broker at the address they are configured for, over HTTP. The stored token goes only to the broker that issued it. Use an `https://` address behind a TLS proxy to encrypt that traffic: the broker itself does not terminate TLS.
- **The broker** hands each message to the sessions that read the log it was posted to: a topic's subscribers, the addressed session for a direct message, every session for a broadcast. Any logged-in identity can read any topic.
- **With the GitHub provider** the broker sends GitHub its client id and, during a login, the device code; it reads the account's login, numeric id and organisation membership, and discards the GitHub token at once. A GitHub token never reaches a client. The optional membership check sends the organisation token you configure to GitHub's API.
- **Adapters** hand delivered messages to their agent. In Claude Code the message becomes part of the session, which Anthropic handles under its own terms, not this project's.

## Contact

Questions go to [GitHub issues](https://github.com/nnemirovsky/peerbus/issues).

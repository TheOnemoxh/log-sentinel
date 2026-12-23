# Threat model

A STRIDE pass over Log Sentinel's data flow. It records what is defended today and what is
accepted as a limitation.

## Assets

- Stored events and alerts (evidence an attacker would like to erase or flood).
- Credentials: user passwords, agent API keys, the JWT secret, database and Redis passwords.
- Detection integrity: rules, the anomaly model and the sliding-window state.
- Availability of the pipeline (a SIEM that stalls is blind).

## Trust boundaries

1. **Internet → nginx (dashboard)**: browsers and agents. TLS is terminated in front (Caddy on the demo VM).
2. **nginx → API**: only nginx may set `X-Forwarded-For` (`SENTINEL_FORWARDED_ALLOW_IPS`).
3. **Agents → API `/ingest`**: authenticated by API key, but the *content* (lines, timestamps, usernames, IPs inside lines) is attacker-controlled.
4. **Syslog senders → syslog receiver**: unauthenticated by protocol; bound to localhost.
5. **API / worker → PostgreSQL and Redis**: internal Docker network, password-protected.
6. **Worker → webhooks**: outbound to chat services; alert text is derived from logs.

## Threats and mitigations

| STRIDE | Threat | Mitigation |
| --- | --- | --- |
| Spoofing | Forged source IP inside an sshd line (`Failed password for invalid user x from <victim> port 1 from <attacker>`) | Anchored parser patterns take the last address; regression test |
| Spoofing | Forged `X-Forwarded-For` to dodge login limits | Uvicorn trusts the header only from the proxy range; nginx overwrites it |
| Spoofing | Password guessing | Argon2, 10 attempts/min per address, lockout per account after 5 failures, audit log |
| Tampering | Pickled model replaced to run code | SHA-256 checksum verified before `joblib.load`; code and model owned by root in the image |
| Tampering | Events with future timestamps wiping windows or partitions | Timestamps outside −7 days/+10 minutes replaced by receive time; windows prune with slack; partitions a week ahead |
| Repudiation | Admin changes rules or users without trace | `audit_log` table for logins, rule toggles, agents and user changes |
| Information disclosure | XSS through log content | React renders text only; CSP `default-src 'self'`; no `dangerouslySetInnerHTML` |
| Information disclosure | Markup injection in chat notifications (`<!channel>`, links) | Slack and Discord text escaped; mentions disabled |
| Information disclosure | Agent key prefixes and the user list exposed to the public viewer | Prefixes and `/users` limited to admins and analysts |
| Denial of service | NUL byte in a line crashing inserts and blocking the stream | NULs replaced before insert; failing batches split; repeat failures dead-lettered |
| Denial of service | Billion-laughs YAML, deep nesting or catastrophic regex in rule dry-runs | Aliases refused, depth and length limits, nested quantifiers refused, analysts only, rate limit, time limit |
| Denial of service | Huge or chunked bodies, long lines, slow syslog senders | Byte-counted body limit, schema bounds, connection cap and idle timeout on syslog |
| Denial of service | Expensive search queries | Safe casts, nesting limit, 31-day range cap, 10 s statement timeout |
| Elevation of privilege | Viewer performing analyst actions | Role checks on every mutating route; tests per role |
| Elevation of privilege | Container escape impact | Non-root user, all capabilities dropped, `no-new-privileges` |

## Accepted risks and future work

- Syslog cannot authenticate senders; it stays on localhost. Remote hosts use the HTTPS agent.
- Sessions are 8-hour JWTs in `sessionStorage` without refresh tokens or MFA.
- A compromised agent key can inject plausible but false events for its host; keys can be revoked and every event records its agent.
- Webhook delivery is retried in memory only; an outage longer than the retries loses notifications (alerts themselves are stored).
- Python's `re` has no timeout: the regex shape check catches the classic patterns, and dry-runs are time-boxed, but a rule committed to the rules folder is trusted.
- The demo VM's SSH host key is learned on first use unless the `DEMO_KNOWN_HOSTS` secret is set.

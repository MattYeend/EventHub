# EventHub

A multi-user security event ingestion service. Trusted systems send batches of events through an HTTP API, reporters query them, and administrators manage the people who use it. It is built with Python, FastAPI and MySQL, and it is designed around ISO 27001:2022 Annex A controls.

## Quick start

You need Python 3.12 or newer, Docker with Compose, and OpenSSL. These commands set up a local development environment on macOS or Linux.

```bash
# 1. Clone and create a virtual environment
git clone https://github.com/MattYeend/EventHub.git
cd EventHub
python3 -m venv .venv && source .venv/bin/activate
python --version                          # must be 3.12 or newer
pip install --upgrade pip
pip install -e ".[dev]"
 
# 2. Create .env with generated secrets (it is git-ignored)
cp .env.example .env && chmod 600 .env
set_env() {
  grep -q "^$1=" .env || printf '%s=\n' "$1" >> .env
  sed -i.bak "s|^$1=.*|$1=$2|" .env && rm .env.bak
}
set_env DB_PASSWORD "$(openssl rand -hex 24)"
set_env DB_ADMIN_PASSWORD "$(openssl rand -hex 24)"
set_env MFA_ENCRYPTION_KEY "$(python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())')"
 
# 3. Start MySQL. It creates both database accounts from .env, so no manual SQL is needed.
docker compose up -d --wait db
 
# 4. Create the schema and the runtime account's rights, then the first administrator
eventhub migrate
eventhub provision-runtime
eventhub create-admin --username admin    # type a passphrase of 14+ characters at the hidden prompt
 
# 5. Run the API (development only: interactive docs at /docs, admin page at /admin)
python -m uvicorn eventhub.api:create_app --factory --env-file .env --host 127.0.0.1 --port 8000
```

Then open <http://127.0.0.1:8000/admin>, sign in as `admin`, and enrol multi-factor authentication. Administrators cannot use any other feature until they have done so.

If port 3306 is already in use, set `DB_PORT=3307` in `.env` before step 3.

## What it does

| Role | Can do |
| --- | --- |
| `admin` | Everything below, plus create, list, update, deactivate and reset users. Must use multi-factor authentication |
| `ingest` | Submit batches of events |
| `reporter` | Query stored events |

People are created and managed through the API or the admin page. Nobody runs `CREATE USER` or `INSERT INTO users` by hand.

### Endpoints

| Method and path | Roles | Purpose |
| --- | --- | --- |
| `POST /auth/login` | anyone | Exchange credentials (and a one-time code if enabled) for a bearer token |
| `POST /auth/logout` | signed in | Revoke the current token |
| `POST /auth/change-password` | signed in | Change your own password. Revokes all your sessions |
| `POST /auth/mfa/enrol` | signed in | Start multi-factor enrolment and receive the secret once |
| `POST /auth/mfa/confirm` | signed in | Enable multi-factor authentication with a valid code |
| `GET /me` | signed in | Show your own profile |
| `POST /users`, `GET /users`, `GET /users/{id}` | admin | Create, list and view users |
| `PATCH /users/{id}` | admin | Change a role or the active flag |
| `POST /users/{id}/reset-password` | admin | Set a temporary password (the user must change it) |
| `POST /events` | ingest, admin | Submit 1 to 1000 events |
| `GET /events` | reporter, admin | Query events in a bounded time window |
| `GET /health` | anyone | Liveness check, no database access |
| `GET /admin` | anyone | Static administration page (it still needs a sign-in to do anything) |

A user flagged `must_change_password`, and an administrator who has not enrolled multi-factor authentication, can reach only `/me`, `/auth/change-password`, `/auth/logout` and the two MFA endpoints.

### Sending events

```bash
TOKEN=$(python scripts/api_login.py ingest.user)    # hidden prompts for password and code
 
curl -s -X POST http://127.0.0.1:8000/events \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"events":[{"occurred_at":"2026-11-28T12:00:00Z","source":"web-01","event_id":"3f2b8c1e-6d0a-4b8e-9a53-1c2d3e4f5a6b","severity":4,"message":"Login failed"}]}'
```

| Field | Rule |
| --- | --- |
| `occurred_at` | ISO 8601 with a timezone. Stored as UTC |
| `source` | `[a-z0-9._-]`, 1 to 64 characters |
| `event_id` | A UUID |
| `severity` | 0 to 7, on the syslog scale (0 emergency, 7 debug) |
| `message` | 1 to 1000 characters. Control characters, including newlines, are replaced with spaces |

Ingestion is idempotent. Re-sending the same `(source, event_id, occurred_at)` never creates a duplicate, so clients and queues can retry safely. Keep `occurred_at` identical on a retry, because it is part of the key.

### Querying events

```bash
curl -s "http://127.0.0.1:8000/events?source=web-01&limit=50" -H "Authorization: Bearer $TOKEN"
```

| Parameter | Default | Rule |
| --- | --- | --- |
| `since`, `until` | last 24 hours | Timezone-aware. The window may not exceed 31 days |
| `source` | all | Same format as above |
| `limit` | 50 | 1 to 200 |
| `cursor` | none | Opaque value from the previous page |

Results are newest first. When a page is full, the response carries an `X-Next-Cursor` header. Pass its value back as `?cursor=` to get the next page. Paging is keyset-based, so deep pages stay fast and rows are never skipped or repeated.

## Configuration

All settings come from environment variables. The application fails to start if a required value is missing or invalid, and error messages name the variable, never its value.

| Variable | Default | Notes |
| --- | --- | --- |
| `APP_ENV` | `production` | `development` or `production` |
| `ENABLE_DOCS` | `false` | Interactive docs at `/docs`. Development only |
| `SESSION_TTL_MINUTES` | `60` | Absolute session lifetime, 5 to 480 |
| `SESSION_IDLE_MINUTES` | `30` | Idle timeout, 5 to 480, not above the lifetime |
| `EVENT_RETENTION_MONTHS` | `12` | Minimum 3. Older partitions are dropped |
| `BREACH_CHECK` | `true` | Reject breached passwords. May be `false` in development only |
| `DB_HOST`, `DB_PORT`, `DB_NAME` | none, `3306`, none | Database location |
| `DB_POOL_SIZE` | `10` | 1 to 32 |
| `DB_USER`, `DB_PASSWORD` | none | **Runtime** account used by the API |
| `DB_ADMIN_USER`, `DB_ADMIN_PASSWORD` | none | **Migration** account used by maintenance commands only |
| `MFA_ENCRYPTION_KEY` | none | Fernet key that encrypts administrators' authenticator seeds |
| `DB_SSL_VERIFY` | `true` | TLS to MySQL is always on. `false` is for development only |
| `DB_SSL_CA` | none | CA bundle. Required when `DB_SSL_VERIFY=true` |

The runtime and migration accounts must be different. Never give the migration credentials to the API.

## Command line

| Command | Account | Purpose |
| --- | --- | --- |
| `eventhub migrate` | migration | Apply pending schema migrations. Safe to run repeatedly |
| `eventhub provision-runtime` | migration | Grant the runtime account its least-privilege table rights |
| `eventhub create-admin --username NAME` | runtime | Create an administrator. The password is read at a hidden prompt |
| `eventhub partitions [--dry-run]` | migration | Create upcoming monthly partitions and drop expired ones |
| `eventhub purge-sessions [--keep-days N]` | migration | Delete expired, revoked and idle sessions |
| `eventhub verify-audit` | runtime | Verify the audit log's hash chain |
| `eventhub reset-password --username NAME` | migration | Set a temporary password, for example after a lost password |
| `eventhub reset-mfa --username NAME` | migration | Remove a user's multi-factor enrolment, for example after a lost device |

Passwords are only ever typed at hidden prompts. They are never passed as arguments, so they stay out of shell history and the process list.

### Scheduled jobs

Run these daily, for example with cron. Both use the migration account and are safe to run more than once.

```bash
0 2 * * * cd /path/to/EventHub && .venv/bin/eventhub partitions
30 2 * * * cd /path/to/EventHub && .venv/bin/eventhub purge-sessions
```

Create partitions before they are needed. The `events` table has a catch-all partition, so inserts never fail, but partition pruning stops helping once data lands there.

## Security model

| Area | How it is handled |
| --- | --- |
| Passwords | Argon2id. 14 to 128 characters, no composition rules, must not contain the username, and are checked against known breaches with k-anonymity |
| Sessions | Opaque 256-bit tokens. Only the SHA-256 digest is stored. Absolute expiry plus an idle timeout. Revoked on password change, reset and deactivation |
| Lockout | Five failed attempts lock an account for 15 minutes, even for the correct password. Wrong one-time codes count too |
| Login errors | Unknown user, inactive, locked, wrong password and wrong code all return the same 401 |
| Multi-factor | TOTP (RFC 6238) with encrypted seeds and replay protection. Mandatory for administrators |
| Database accounts | The runtime account has `SELECT`, `INSERT` and `UPDATE` only, and `SELECT`, `INSERT` on `audit_log`. DDL and deletion need the migration account |
| Audit trail | Security-relevant actions are written to `audit_log` with control characters stripped. Each row is hash-chained to the previous one, and `eventhub verify-audit` detects edits and deletions |
| Input | Strict schemas reject unknown fields. All SQL uses parameter placeholders. Event messages have control characters removed to prevent log forging |
| Transport | TLS to MySQL with certificate and hostname verification outside development. TLS at the reverse proxy |
| Headers | `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` and `X-Frame-Options: DENY` on every response |
| Admin page | Served from the API's own origin with a strict Content Security Policy, no inline script, no cookies and no web storage, so no CORS rules are needed and CSRF does not apply |
| Secrets | Read only from the environment. Never printed in `repr`, logs, audit rows or error messages |

### ISO 27001:2022 Annex A mapping

| Control | Where it is addressed |
| --- | --- |
| A.5.15, A.8.3 Access control, information access restriction | Role checks on every protected route, least-privilege database accounts |
| A.5.16, A.5.18 Identity management, access rights | Users and roles created and changed in one place, with an audit trail |
| A.5.17, A.8.5 Authentication information, secure authentication | Argon2id, lockout, MFA, breach check, generic errors, rate limiting at the proxy |
| A.8.2 Privileged access rights | Separate administrator role, last-administrator protection, separate migration account |
| A.8.9 Configuration management | Infrastructure and schema in version control, secure defaults, hardened containers |
| A.8.10 Information deletion | Enforced retention by dropping expired partitions, with audited deletions |
| A.8.13 Information backup | Encrypted backups and a restore test |
| A.8.15 Logging | Audit log with tamper evidence, attributed and deduplicated event store |
| A.8.24 Use of cryptography | TLS everywhere, encrypted authenticator seeds, hashed tokens and passwords |
| A.8.25, A.8.28 Secure development, secure coding | Ruff security rules, Bandit and `pip-audit` in the quality gate, allow-list validation |

This describes how the code supports the controls. It is not a certification, and an ISO 27001 assessment covers organisational processes as well as software.

## Running in containers

The compose file also defines a hardened API container behind a TLS reverse proxy. Containers run as a non-root user with a read-only filesystem, no capabilities and `no-new-privileges`. The proxy rate-limits sign-in endpoints per client address and caps request bodies at 2 MB.

```bash
# Development certificate for the proxy (git-ignored)
mkdir -p certs
openssl req -x509 -newkey rsa:3072 -nodes -keyout certs/server-key.pem -out certs/server.pem \
  -days 365 -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
chmod 600 certs/server-key.pem            # use 644 for this development key only if the proxy cannot read it
 
docker compose build api
docker compose up -d --wait
curl -sk https://127.0.0.1:8443/health
 
# Maintenance with the migration account, inside a container
docker compose run --rm tools migrate
docker compose run --rm tools partitions --dry-run
```

The API container receives runtime credentials only. The `tools` service, which is not started by `docker compose up`, carries the migration account.

For production, use a real certificate, set `APP_ENV=production`, keep `ENABLE_DOCS=false`, set `DB_SSL_VERIFY=true` with a CA bundle, and pin the base image digests in the `Dockerfile`.

## Backups

```bash
export BACKUP_PASSPHRASE="$(openssl rand -base64 24)"    # keep it in a password manager
scripts/backup.sh                                         # writes an encrypted dump to backups/
scripts/restore_test.sh backups/eventhub-<timestamp>.sql.gz.enc
```

`backup.sh` writes an AES-256 encrypted, compressed dump, a SHA-256 checksum and a row-count manifest. `restore_test.sh` loads the backup into a throwaway MySQL container and compares row counts. Run it on a schedule, because an untested backup is only a hope. Losing the passphrase makes every backup unreadable.

## Development

```bash
source .venv/bin/activate
ruff format . && ruff check . && pytest -q      # format, lint (including security rules), test
bandit -q -r src                                # static security analysis
pip-audit --skip-editable                       # known vulnerabilities in dependencies
```

Unit tests run without a database. Run all four before every commit.

### Project layout

| Path | Contents |
| --- | --- |
| `src/eventhub/config.py` | Environment-based configuration that fails closed |
| `src/eventhub/db.py` | Pooled, TLS-protected database access |
| `src/eventhub/migrate.py`, `migrations/` | Forward-only SQL migrations with checksums and a named lock |
| `src/eventhub/accounts.py`, `security.py` | Users, sessions, authentication, hashing and password policy |
| `src/eventhub/mfa.py`, `breach.py` | One-time codes and the breached-password check |
| `src/eventhub/audit.py` | Hash-chained audit trail and its verification |
| `src/eventhub/grants.py` | Least-privilege grants for the runtime account |
| `src/eventhub/ingest.py`, `reporting.py` | Event ingestion and keyset-paged queries |
| `src/eventhub/partitions.py` | Partition maintenance and retention |
| `src/eventhub/api.py`, `routes_*.py`, `deps.py`, `schemas.py` | The FastAPI application |
| `src/eventhub/web/` | Static administration page |
| `src/eventhub/cli.py` | The `eventhub` command |
| `deploy/`, `docker/`, `Dockerfile`, `docker-compose.yml` | Proxy configuration, database initialisation and containers |
| `scripts/` | Sign-in helper, backup and restore test |
| `tests/` | Unit tests |

### Contributing
 
1. Create a GitHub issue with acceptance criteria and its ISO 27001 mapping.
2. Create a branch named after the issue, for example `12-add-feature`.
3. Commit in small steps with the issue number first, for example `git commit -m "#12 Add the feature"`.
4. Run the quality gate above, and check `git diff origin/main --name-only` contains no `.env`, `.venv`, `.pem` or `certs/` files.
5. Open a pull request that says `Closes #12`.

## Known limitations

1. The breached-password check fails open if the range service is unreachable, so an outage cannot block every password change.
2. Multi-factor recovery relies on `eventhub reset-mfa` from a terminal. There are no recovery codes yet.
3. Event deduplication includes `occurred_at`, so retries must reuse the original timestamp.
4. Timestamps use `TIMESTAMP` columns in a few tables, which reach their limit in 2038.
5. The audit chain shows that rows were not changed or removed, but it is only as trustworthy as the database that holds it. Copy its latest head to an external log for stronger assurance.
6. The development setup uses `DB_SSL_VERIFY=false` and a self-signed proxy certificate. Neither is suitable for production.

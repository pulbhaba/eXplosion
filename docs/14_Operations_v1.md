# 14. Operations

How to probe and monitor a running eXplosion instance, and how to back up and restore the accounts
and key material it cannot run without.

## Health probes

Spring Boot Actuator serves the probes under `/actuator`. Anyone may call them, because
orchestrators and load balancers probe without credentials. Anonymous callers and accounts without
the `ADMIN` role only see the overall status, for example `{"status":"UP"}`; an `ADMIN` account
(bearer token or HTTP Basic) also sees each component and its details.

| Endpoint | Includes | Answers 503 when | Use it for |
| --- | --- | --- | --- |
| `GET /actuator/health/liveness` | `livenessState` | the application is broken beyond recovery | Restarting the container (Kubernetes `livenessProbe`, Docker `HEALTHCHECK`). |
| `GET /actuator/health/readiness` | `readinessState`, `db` | the instance is starting, shutting down, or cannot reach its database | Sending traffic to the instance (Kubernetes `readinessProbe`, load balancer, compose `depends_on: service_healthy`). |
| `GET /actuator/health` | every health indicator | any indicator is down | Manual checks only. |

The database is part of readiness and not of liveness on purpose: a database outage takes every
instance out of rotation, but restarting them would not bring the database back.

The runtime image is Alpine without curl, so a container health check uses busybox `wget`:

```yaml
healthcheck:
  test: ["CMD-SHELL", "wget -q -O /dev/null http://127.0.0.1:8080/actuator/health/readiness"]
  interval: 10s
  timeout: 5s
  retries: 12
  start_period: 60s
```

Kubernetes:

```yaml
livenessProbe:
  httpGet: { path: /actuator/health/liveness, port: 8080 }
readinessProbe:
  httpGet: { path: /actuator/health/readiness, port: 8080 }
startupProbe:
  httpGet: { path: /actuator/health/liveness, port: 8080 }
  failureThreshold: 30
  periodSeconds: 5
```

Do not route `/actuator` through a public reverse proxy. The probes reveal nothing beyond the
status, but nothing outside the private network needs them.

## Exposed endpoints

`management.endpoints.web.exposure.include=health,metrics,prometheus`. Any other actuator endpoint,
including `mappings` (exposed before), answers 404. `metrics` and `prometheus` require an `ADMIN`
account: a request without credentials gets 401 and one from any other account 403. To expose
another endpoint temporarily, set `MANAGEMENT_ENDPOINTS_WEB_EXPOSURE_INCLUDE`; every exposed
endpoint other than `health` still requires `ADMIN`. Never expose `env`, `configprops` or
`heapdump`: they can contain the keys described below.

## Metrics

`GET /actuator/metrics/<name>` shows one meter; `GET /actuator/prometheus` serves every meter in the
Prometheus text format. Besides the standard JVM, HTTP server, Tomcat, HikariCP and process meters,
the service counts authentication events:

| Meter (Prometheus name) | Tags | Counts |
| --- | --- | --- |
| `auth.logins` (`auth_logins_total`) | `result`: `success`, `failure`, `locked` | Sign-ins with a username and password (hosted login form, HTTP Basic, password grant) or a social login. An account with MFA counts as one success once its second step passes. `failure` is a refused password, unknown account or disabled account; `locked` is an attempt refused because the account is locked. An outage (for example the database being unreachable) is not counted. |
| `auth.mfa.verifications` (`auth_mfa_verifications_total`) | `result`: `success`, `failure` | Second-step code checks (TOTP or recovery code), at sign-in and in the self-service calls that ask for a code. A wrong code counts here, not as a login failure, but still counts toward the account lockout. |
| `auth.tokens.issued` (`auth_tokens_issued_total`) | `grant_type`, `client_id` | Access tokens issued by `POST /oauth2/token`. `grant_type` is one of `authorization_code`, `refresh_token`, `client_credentials`, `password`, the device-code, token-exchange and JWT-bearer URNs, or `other`. `client_id` is the registered client. |
| `auth.tokens.revoked` (`auth_tokens_revoked_total`) | `source`: `revocation_endpoint`, `logout`, `credential_change` | `revocation_endpoint`: accepted `POST /oauth2/revoke` requests (the endpoint answers 200 for an unknown token too). `logout`: the access token and the refresh token's authorization revoked by `POST /user/logout`. `credential_change`: stored authorizations deleted by a password change or reset, an MFA change or an admin account change. |

Tags never carry a username, email address, token, code or secret. `grant_type` only takes the
values above, so a client cannot add tag values; `client_id` only takes registered client ids. The
counters with fixed tags exist at zero from startup, so rates and alerts work before the first
event. HTTP Basic authenticates every request, so a client that calls the API with Basic credentials
counts one login per request.

Prometheus scrapes with the credentials of an `ADMIN` account:

```yaml
scrape_configs:
  - job_name: explosion
    metrics_path: /actuator/prometheus
    basic_auth:
      username: metrics-admin
      password_file: /etc/prometheus/explosion-password
    static_configs:
      - targets: ["auth-api:8080"]
```

HTTP Basic is refused for an account with MFA, so use a dedicated `ADMIN` account without MFA,
with a long random password, used for nothing else, and reachable only from the private network.
Useful alerts: a rise of `rate(auth_logins_total{result="failure"}[5m])` or of `result="locked"`
(password guessing), `auth_mfa_verifications_total{result="failure"}`, and readiness failing.

## Login sessions

The hosted login (the `/login` form, the MFA code form, social login and the
`/oauth2/authorize` request they resume) uses an HTTP session. Spring Session JDBC stores these
sessions in the auth database instead of the memory of one instance, so a request may land on any
replica in the middle of a login, and no sticky sessions are needed. The JSON API under `/admin/**`
and `/user/**` and the token endpoint are stateless and never create a session.

Storage:

- Tables `SPRING_SESSION` (one row per session: id, creation and last-access time, idle timeout,
  expiry time, the signed-in account in `PRINCIPAL_NAME`) and `SPRING_SESSION_ATTRIBUTES` (one row
  per attribute, Java-serialized). Flyway creates both (`V6__spring_session.sql`); the application
  never creates or changes them (`spring.session.jdbc.initialize-schema=never`).
- A session holds the signed-in security context, the saved authorization request, the CSRF token
  of the login forms, a pending MFA sign-in, the social-login authorization request and the last
  login error. It never holds a password or password hash: a pending MFA sign-in keeps only a
  SHA-256 fingerprint of the stored hash, and a social login keeps the account name, roles and the
  provider's profile attributes.
- An attribute that cannot be read back (written by a release whose classes differ, for example
  during a rolling upgrade across a Spring Security upgrade) is treated as absent: that user signs
  in again instead of getting an error.
- Sessions held in memory by a release before this one are not migrated: after the upgrade, users
  who were in the middle of a hosted login sign in again. Issued tokens are not affected.

Settings (see [`15_Configuration_and_Deployment_Reference_v1.md`](15_Configuration_and_Deployment_Reference_v1.md#other-settings)):

| Setting | Environment variable | Default |
| --- | --- | --- |
| `server.servlet.session.timeout` | `APP_AUTH_SESSION_TIMEOUT` | `30m` of inactivity |
| `server.servlet.session.cookie.name` | `APP_AUTH_SESSION_COOKIE_NAME` | `SESSION` |
| `server.servlet.session.cookie.secure` | `APP_AUTH_SESSION_COOKIE_SECURE` | empty: Secure when the request is HTTPS |
| `server.servlet.session.cookie.same-site` | `APP_AUTH_SESSION_COOKIE_SAME_SITE` | `lax` |
| `spring.session.jdbc.cleanup-cron` | `APP_AUTH_SESSION_CLEANUP_CRON` | `0 * * * * *` (every minute) |

The cookie is always `HttpOnly`. Behind a TLS-terminating proxy that is trusted
(`APP_AUTH_TRUSTED_PROXIES`) and sends `X-Forwarded-Proto: https`, the cookie is already `Secure`;
set `APP_AUTH_SESSION_COOKIE_SECURE=true` when the service is reachable over HTTPS only. Keep
`SameSite=Lax`: the social-login callback is a cross-site top-level redirect, which `Strict` would
send without the cookie. `None` requires `Secure`.

Cleanup: each instance deletes the expired sessions on the cleanup schedule (one indexed
`DELETE` on `EXPIRY_TIME`). Several replicas doing it at once is harmless. To run it on one
instance only, set `APP_AUTH_SESSION_CLEANUP_CRON=-` on the others. A session past its timeout is
refused even before the cleanup removes it.

Multiple replicas:

- All replicas must use the same database and the same session settings. No load-balancer
  affinity is needed.
- A password change or reset, an MFA change and an admin credential change end the account's login
  sessions by marking them expired in the store (found through `PRINCIPAL_NAME`). The next request
  on such a session is signed out and sent to the login page by whichever replica receives it, before
  it can obtain a new authorization code.
- `prompt=login`, `max_age=0`, logout and RP-initiated logout delete the session from the store.
- Each request with a session reads it from the database (and the expiry check reads it again), and
  a request that changes the session writes it back; size the connection pool for that.
- Back up the session tables with the rest of the database, or leave them out: restoring without
  them only signs users out of the hosted login.

## Backup and restore

Back up these four items together. Without the database nothing survives; without the keys the
restored data is only partly usable.

| Item | Where it is | What losing it breaks |
| --- | --- | --- |
| Auth database | MySQL schema configured by `spring.datasource.url` (`auth` by default). Accounts, roles, password hashes, MFA secrets (encrypted) and recovery codes (hashed), stored OAuth2 authorizations and consents, registered clients, login sessions, revoked token ids, password-reset requests, audit tables and `flyway_schema_history`. | Everything. |
| JWT signing key | `AUTH_JWT_RSA_PRIVATE_KEY` or the file in `AUTH_JWT_RSA_PRIVATE_KEY_FILE`; with `generate-if-missing` (dev only) the file in `AUTH_JWT_GENERATED_KEY_FILE` (`./data/jwt-signing-key.pem`). | A new key gets a new `kid`, so every issued access token stops verifying at resource servers and users sign in again. Recoverable, but disruptive. |
| MFA encryption key | `APP_AUTH_MFA_ENCRYPTION_KEY`. | The stored authenticator secrets cannot be decrypted, so every account with MFA can no longer pass the second step. Only an admin MFA reset (or recovery codes) gets them back in. Not recoverable. |
| Reset-token secret | `ENCRYPT_SECRET` and `ENCRYPT_SALT` (`spring.security.client.secret` / `.salt`). | Open password-reset links stop working. They expire after `APP_AUTH_PASSWORD_RESET_TOKEN_TTL` (15 minutes) anyway, so the impact is small, but keep it with the rest so a restore behaves exactly like the original. |

The OAuth client secrets come from configuration (`app.auth.clients[<i>].secret`) and are stored
hashed in the database; keep the configuration in your secret store as usual.

### Taking a backup

1. Dump the database consistently while the service runs:

   ```bash
   mysqldump --single-transaction --routines --triggers --set-gtid-purged=OFF \
     -h "$DB_HOST" -u "$DB_USER" -p auth | gzip > "auth-$(date -u +%Y%m%dT%H%M%SZ).sql.gz"
   ```

2. Copy the JWT signing key PEM (and the previous key during a rotation), the MFA encryption key and
   the reset-token secret and salt from the secret store into the same backup set.
3. Encrypt the backup set (for example `age` or `gpg`) with a key that is not stored next to it. The
   set holds password hashes, every key that protects the rest, and the means to sign tokens for any
   account: treat it like the production secrets.
4. Keep several generations off the host, and record the application version: the restore needs a
   version whose migrations are at least as new as the dump's `flyway_schema_history`.

Point-in-time recovery needs MySQL binary logs in addition to the dumps; that is a database setting
outside this service.

### Restoring

1. Stop every instance, so none writes to the database during the restore.
2. Create an empty schema and load the dump:

   ```bash
   mysql -h "$DB_HOST" -u "$DB_USER" -p -e 'CREATE DATABASE auth'
   gunzip -c auth-<timestamp>.sql.gz | mysql -h "$DB_HOST" -u "$DB_USER" -p auth
   ```

3. Put the backed-up JWT signing key, MFA encryption key and reset-token secret and salt back into
   the secret store under the same variables.
4. Start one instance of the recorded version (or newer). Flyway applies any newer migrations;
   Hibernate validates the schema and the instance refuses to start if it does not match.
5. Run the checks below, then start the other instances.

### Testing the restore

A backup counts only once a restore from it has passed these checks. Run the drill against a
separate, private environment after every change to the backup procedure, and at least every
quarter:

1. Restore the latest backup set into the drill environment as above, with the drill's own
   datasource, issuer and network.
2. `GET /actuator/health/readiness` answers `{"status":"UP"}`, and as an `ADMIN` account shows
   `db` `UP`.
3. `GET /oauth2/jwks` publishes the same `kid` as production: the signing key was restored.
4. A known test account without MFA gets a token with the password grant (or the hosted login),
   and `GET /user/<username>` with that token answers 200: accounts and password hashes are intact.
5. A known test account with MFA signs in with a current TOTP code: the MFA encryption key matches
   the restored secrets. A `500` or a refused correct code means the key does not match.
6. A password-reset request for the test account produces a link whose token the reset accepts:
   the reset-token secret works.
7. `SELECT version, success FROM flyway_schema_history ORDER BY installed_rank` shows every
   migration successful, and the account and client counts match the production numbers taken at
   backup time.
8. Record the date, the backup set, the duration and the result, then destroy the drill
   environment and its copy of the keys.

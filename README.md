# eXplosion

A modular Spring Boot–based authentication and authorization service. It provides:

- OAuth2 Authorization Server (Authorization Code, Client Credentials, Password, Refresh Token)
- Basic authentication for selected endpoints
- User registration and lookup
- Password change and password reset request with pluggable notification channels (email, SMS, logging)
- MySQL persistence for users, roles, and OAuth2 tokens/clients

This repository is organized as a Gradle multi-module project.

## Repository Structure

- `auth-api/` — Spring Boot application exposing REST endpoints and hosting the OAuth2 Authorization Server
- `auth-data/` — JPA entities and Spring Data repositories (database layer)
- `auth-client/` — DTOs, exceptions, and utilities shared with clients/other modules
- `docs/` — Additional system documentation (architecture, flows, deployment, etc.)
- `api.http` — HTTP request examples for local testing (IntelliJ HTTP client compatible)

## Key Features

- Spring Boot 3.5.x, Java 17
- OAuth2 Authorization Server (`spring-security-oauth2-authorization-server:1.5.x`, managed by the Spring Boot BOM)
- Bearer-token JSON API under `/user/**` and `/admin/**`; `/public/**` is open
- OAuth2 clients configured as a list (`app.auth.clients`), with per-client audiences and token lifetimes; the
  Albedo clients and branding live in the `albedo` profile
- Optional two-step sign-in (TOTP authenticator apps, single-use recovery codes)
- Pluggable password reset notification channels (email, SMS, log)
- CORS enabled and permissive by default (configure for production)
- Actuator enabled with mappings endpoint exposed

## Prerequisites

- JDK 17. The Gradle toolchain targets Java 17 and does not download a JDK, so Gradle must find a JDK 17 installation
  (for example through `JAVA_HOME` or a standard install location).
- Gradle (wrapper included)
- MySQL 8.x running locally with a database named `auth` and credentials configured (see Configuration)

Quick MySQL setup (example):

```
CREATE DATABASE auth CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER 'root'@'%' IDENTIFIED BY 'test_pass';
GRANT ALL PRIVILEGES ON auth.* TO 'root'@'%';
FLUSH PRIVILEGES;
```

Adjust credentials as needed. In development, you can use any user; just ensure the `spring.datasource.*` properties
match.

## Build

From the project root:

```
./gradlew clean build
```

This builds all subprojects and runs tests (if present). The main application lives in `auth-api`.

## CI and releases

eXplosion CI runs `./gradlew clean build` for pull requests targeting `dev`,
pushes to `dev`, and semver release tags. Every run verifies the bootable
`auth-api` JAR and uploads it as a workflow artifact.

Push a semver tag such as `v0.1.0` to publish a GitHub Release containing:

- `explosion-<tag>.jar`
- `explosion-<tag>.jar.sha256`

The production Compose stack downloads these assets from the tagged release and
verifies the checksum before building the auth runtime image.

### Security scans

The `eXplosion security scans` workflow runs CodeQL, a Trivy scan of the `auth-api`
container image (OS packages and Java dependencies), and a gitleaks secret
scan on pull requests, pushes to `dev`, and weekly. It fails on fixable
CRITICAL or HIGH vulnerabilities and on unreviewed secrets; findings appear in
the repository's code scanning alerts. Reviewed exceptions live in
`.trivyignore.yaml` and `.gitleaksignore`. See
[`12_Security_Scanning_v1.md`](docs/12_Security_Scanning_v1.md) for the gate
policy, local commands, and false-positive handling. The scan builds
`auth-api/Dockerfile`. The production image is built from
`infrastructure/docker/auth.Dockerfile` in `albedo-infrastructure`, so its OS
package results apply to production only while both runtime stages stay
aligned.

## Run Locally

From the project root, run the API app:

```
SPRING_PROFILES_ACTIVE=dev,albedo ./gradlew :auth-api:bootRun
```

The application starts by default on `http://localhost:8080`. The `albedo` profile registers the Albedo OAuth
clients (see [OAuth clients](#oauth-clients)); without it no client is registered.

This needs a local MySQL server with the `auth` database (see Prerequisites).

### Run with Docker Compose

The local Docker Compose stack lives in the
[`albedo-infrastructure`](https://github.com/pulbhaba/albedo-infrastructure)
repository, so this repository has no Compose file of its own. The stack runs
MySQL, auth-api, novels-api, and the frontend. It builds auth-api from
`auth-api/Dockerfile` in the sibling `backend/auth` checkout, so keep the
workspace layout with `infrastructure/` and `backend/auth/` side by side.

From the workspace root:

```
cd infrastructure
cp .env.example .env
docker compose up --build -d
```

- Environment variables: `.env.example` lists every setting with development
  defaults, and the infrastructure README describes each one under
  "Local development configuration". For auth-api these are
  `SPRING_PROFILES_ACTIVE`, `SPRING_DATASOURCE_URL`,
  `SPRING_DATASOURCE_USERNAME`, `SPRING_DATASOURCE_PASSWORD`, `AUTH_HOST_PORT`,
  `AUTH_ISSUER` (passed to auth as `APP_AUTH_ISSUER`), the `APP_AUTH_CLIENT_*`
  web client settings, and the `APP_AUTH_MOBILE_*` and `APP_AUTH_CLI_*` PKCE client settings. They
  map to the properties in [Configuration](#configuration).
  `SPRING_PROFILES_ACTIVE` must include `albedo` (for example `dev,albedo`):
  the Albedo clients and branding come from that profile, and the
  `APP_AUTH_CLIENT_*`, `APP_AUTH_MOBILE_*` and `APP_AUTH_CLI_*` settings only
  take effect with it.
- Database initialization: the MySQL container creates the `auth` database on
  its first start and keeps it in the `mysql-data` volume. auth-api waits for
  the MySQL health check, then Flyway creates or upgrades its tables on startup
  (see [Database migrations](#database-migrations)), and auth-api inserts the
  roles and the OAuth2 clients when they are missing. No manual SQL is needed.
  An existing `mysql-data` volume from a build before Flyway is baselined at
  schema version 1 on the first start, then `V2` adds the pen name columns that
  builds before #49 did not create. Back it up first; see
  [Database migrations](#database-migrations).
- Signing key: with the `dev` profile, auth-api generates a JWT signing key on
  the first start at `/app/data/jwt-signing-key.pem` and keeps it in the
  `auth-data` volume, so tokens stay valid when the container is recreated.
  `docker compose down --volumes` deletes the database and the key.
- To rebuild auth-api after changing code here, run
  `docker compose up --build -d auth-api` from `infrastructure/`.

Smoke check, with the default `AUTH_HOST_PORT=8080`:

```
docker compose ps
curl -s http://localhost:8080/oauth2/jwks
curl -s -u albedo-client:albedo-secret -d 'grant_type=client_credentials' -d 'scope=read' \
  http://localhost:8080/oauth2/token
```

`docker compose ps` shows `albedo-mysql` as healthy and `auth-api` as running.
The JWKS endpoint returns one RSA key, and the token request returns an
`access_token`. Create an admin account with `local-user` as described below.

On startup, roles from `auth-client`'s `Role` enum are inserted via a `CommandLineRunner` (`AuthApplication`).

## Local user administration

The auth executable JAR includes a headless `local-user` command for bootstrapping and local account
administration. It uses the same database, password policy, and delegating password encoder as the web
service and exits without starting the HTTP server.

Build the executable JAR:

```
./gradlew :auth-api:bootJar
```

Create the first `ROLE_ADMIN` account without exposing the password in process arguments:

```
read -rsp "Password: " AUTH_PASSWORD; echo
printf '%s\n' "$AUTH_PASSWORD" | java -jar auth-api/build/libs/auth-api.jar local-user add \
  --username admin \
  --role ROLE_ADMIN \
  --password-stdin
unset AUTH_PASSWORD
```

When run in an interactive terminal, omit `--password-stdin` to enter and confirm the password at a
hidden prompt. Passwords are never accepted as command-line arguments and are never printed.

`--role` is repeatable and accepts canonical or short names (`ROLE_ADMIN` or `admin`). It defaults to
`ROLE_USER`. `local-user add` also accepts `--email`, `--first-name`, `--last-name`, and `--disabled`.

Control whether an existing account may sign in:

```
java -jar auth-api/build/libs/auth-api.jar local-user disable --username alice
java -jar auth-api/build/libs/auth-api.jar local-user enable --username alice
```

Reset two-step sign-in (MFA) for a user who lost both the authenticator and the recovery codes. An administrator
normally does this in the app (`DELETE /admin/users/{username}/mfa`, see [REST Endpoints](#rest-endpoints-selected)),
which also ends the user's hosted-login sessions. The command remains for when no administrator can sign in:

```
java -jar auth-api/build/libs/auth-api.jar local-user mfa-reset --username alice
```

`mfa-reset` removes the account's authenticator secret and recovery codes and deletes its stored OAuth2
authorizations (refresh tokens included), so the account signs in with the password alone until the user sets up
two-step sign-in again. Confirm the user's identity before running it. Hosted-login sessions live in the memory of
the running service and are not ended by the command; they end on their own or when the service restarts. Access
tokens already issued stay valid until they expire. The command needs no MFA encryption key.

Use `local-user --help` for the full command reference. Exit status is `0` for success or help, `2` for
invalid input or duplicate users, and `1` for database or runtime failures.

The same command is available inside the local and production Compose containers. To bootstrap a user in a
running local stack from the `infrastructure/` checkout:

```
read -rsp "Password: " AUTH_PASSWORD; echo
printf '%s\n' "$AUTH_PASSWORD" | docker compose exec -T auth-api \
  java -jar /app/app.jar local-user add --username admin --role ROLE_ADMIN --password-stdin
unset AUTH_PASSWORD
```

For the production stack, use `docker compose -f docker-compose.prod.yml exec -T auth-api ...`. To create
the bootstrap admin before starting the web service, replace `exec -T` with `run --rm -T` and omit
`java -jar /app/app.jar` (the image entrypoint supplies it).

An operator can then sign in as that admin and approve `ROLE_EDITOR` promotion requests through
`/admin/promotions`. The account created above is admin-only: `ROLE_ADMIN` covers administration and does not
include writer or reader rights (see [Role model](#role-model)). Repeat `--role` to give one account several
roles. `local-user disable` prevents an account from signing
in, and `local-user enable` restores access.

Public self-registration always creates an enabled `ROLE_USER` account. The registration endpoint ignores
client-supplied IDs, roles, and enabled state.

### Username rules

New usernames (registration, `local-user add`, `UserService#createUser`) must be 3–32 characters of ASCII
letters, digits, `_`, `-` or `.`, start with a letter or digit, and contain no `..` and no trailing `.`. The names
`me`, `api`, `user`, `users`, `public`, `oauth2`, `login`, `logout`, `null` and `undefined` are reserved (ignoring
case). Usernames are unique ignoring case. Accounts created before this rule keep working; see
[Username policy](docs/03_User_Registration_v1.md#username-policy) for the details and for handling existing
non-compliant names.

## Configuration

Most configuration lives in `auth-api/src/main/resources/application.properties` (plus `application-dev.yaml` and
the Albedo-specific `application-albedo.properties`). You can
override properties via environment variables. Important properties:

Database:

- `spring.datasource.driver-class-name` (default: `com.mysql.cj.jdbc.Driver`)
- `spring.datasource.url` (default: `jdbc:mysql://localhost:3306/auth`)
- `spring.datasource.username` (default: `root`)
- `spring.datasource.password` (default: `test_pass`)
- `spring.jpa.hibernate.ddl-auto` (default: `validate`; Flyway owns the schema, see
  [Database migrations](#database-migrations))
- `spring.flyway.baseline-on-migrate` (default: `true`) and `spring.flyway.baseline-version` (default: `1`): adopt a
  database created before Flyway as version 1

OAuth2:

- `app.auth.issuer` (env: `APP_AUTH_ISSUER`, default: `http://localhost:8080`)
- `app.auth.access-token-ttl` (env: `APP_AUTH_ACCESS_TOKEN_TTL`, ISO-8601 duration, default: `PT1H`): access token
  lifetime of clients that set none
- `app.auth.refresh-token-ttl` (env: `APP_AUTH_REFRESH_TOKEN_TTL`, ISO-8601 duration, default: `PT12H`): refresh
  token lifetime of clients that set none

### OAuth clients

Clients are configured as a list, `app.auth.clients[<i>].*` (in properties files, or as environment variables such
as `APP_AUTH_CLIENTS_0_CLIENT_ID`). Nothing is configured by default, so a deployment without client configuration
registers no client. Each entry has:

| Key | Meaning |
|-----|---------|
| `client-id` | Required, unique. Also the registration id of a client created from configuration. |
| `type` | `confidential` (default): authenticates with `client_secret_basic` or `client_secret_post`, refresh tokens are reused. `public`: no secret (`none`), refresh tokens rotate on every use. |
| `secret` | Required for a confidential client, not allowed for a public one. Pass it from the environment; it is stored hashed. |
| `grant-types` | Required, comma separated: `authorization_code`, `refresh_token`, `client_credentials`, `password`. Public clients may use only `authorization_code` and `refresh_token`. |
| `redirect-uris` | Comma separated; required with `authorization_code`. A loopback IP literal (`http://127.0.0.1/...`, `http://[::1]/...`) matches any port (RFC 8252 section 7.3). |
| `post-logout-redirect-uris` | Comma separated. |
| `scopes` | Comma separated. |
| `audiences` | Comma separated `aud` values of the client's access tokens. Empty: the client id alone. |
| `require-pkce` | Default `true` for public clients (which cannot turn it off) and `false` for confidential ones. |
| `require-consent` | Default `false`. |
| `access-token-ttl`, `refresh-token-ttl` | Durations; default to the global `app.auth.access-token-ttl` and `app.auth.refresh-token-ttl`. |

At startup every configured client is created when missing and updated in place when its registration differs from
the configuration: it keeps its registration id, and its stored secret hash while the configured secret matches it.
Registrations that are not configured are left in the database untouched. An invalid entry fails startup with a
message naming it.

```
app.auth.clients[0].client-id=web
app.auth.clients[0].type=confidential
app.auth.clients[0].secret=${WEB_CLIENT_SECRET}
app.auth.clients[0].grant-types=authorization_code,refresh_token
app.auth.clients[0].redirect-uris=https://app.example.com/callback
app.auth.clients[0].scopes=read,write
app.auth.clients[0].audiences=api.example.com
```

### Albedo profile

`application-albedo.properties` holds everything specific to Albedo. Activate it next to the environment profile,
for example `SPRING_PROFILES_ACTIVE=dev,albedo` or `prod,albedo`. It configures the three Albedo clients below, the
MFA issuer `Albedo`, the password-reset subject `Albedo Auth Password Reset`, and the Albedo banner. The existing
environment variables keep their meaning under it:

- `app.auth.client-id` (env: `APP_AUTH_CLIENT_ID`, default: `albedo-client`)
- `app.auth.client-secret` (env: `APP_AUTH_CLIENT_SECRET`): required. Only the `dev` profile falls back to the
  development secret `albedo-secret` (`app.auth.albedo.dev-client-secret`); without the variable and outside `dev`,
  startup fails with "a confidential client requires a secret", so a stored secret is never replaced by the
  public development one.
- `app.auth.client-scopes` (env: `APP_AUTH_CLIENT_SCOPES`, default: `openid,profile,read,write`)
- `app.auth.client-redirect-uri` (env: `APP_AUTH_CLIENT_REDIRECT_URI`, default:
  `http://127.0.0.1:8080/login/oauth2/code/albedo-client`)
- `app.auth.mobile.*` and `app.auth.cli.*` (env: `APP_AUTH_MOBILE_*`, `APP_AUTH_CLI_*`), described below.

Each Albedo client's access tokens carry its own client id as `aud`, as before clients were configured. A key of the
list can also be overridden directly, for example `APP_AUTH_CLIENTS_0_AUDIENCES` for the web client.

Albedo web client (`albedo-client`): confidential, grants `client_credentials`, `password`, `refresh_token` and
`authorization_code`, refresh tokens reused, no PKCE requirement, no consent screen.

Albedo mobile (public PKCE) client (`albedo` profile):

- A second client, `albedo-mobile`, is registered on startup. It is a public client (no secret) that
  must use Authorization Code + PKCE (`S256`) and may use only the `authorization_code` and `refresh_token` grants.
  It cannot use the password or client-credentials grants. The existing `albedo-client` is unchanged.
- Users sign in on the hosted `/login` form (CSRF-protected, subject to account lockout and rate limiting) when
  the app opens `/oauth2/authorize` in the system browser.
- Refresh tokens rotate on every use; the old token stops working. A refresh token alone (plus the `client_id`)
  refreshes or revokes (`POST /oauth2/revoke`) for this client, so the apps must keep it in secure storage.
- Access tokens carry the same `roles` claim as the password grant. OIDC is not enabled, so request the `read`
  and `write` scopes, not `openid`.
- Signing out of an app (`POST /user/logout`) revokes its tokens but cannot end the browser's hosted login session:
  it is a bearer-token API call, and the session lives in a cookie of the browser the app opened (Android Custom Tabs
  share it with the user's browser). The next authorization request would sign the same user in silently. After a
  sign-out, or to switch accounts, the app adds `prompt=login` to the authorization request (see
  [Authorization request parameters](#authorization-request-parameters)).
- `app.auth.mobile.client-id` (env: `APP_AUTH_MOBILE_CLIENT_ID`, default: `albedo-mobile`)
- `app.auth.mobile.redirect-uris` (env: `APP_AUTH_MOBILE_REDIRECT_URIS`, comma separated, default:
  `org.akbo.albedo.novels:/oauth2redirect`)
- `app.auth.mobile.scopes` (env: `APP_AUTH_MOBILE_SCOPES`, default: `read,write`)
- Changed values are applied to the stored registration on the next start.
- `POST /login` and `POST /login/mfa` are each rate limited per client IP like the public endpoints below.

Albedo command-line (public PKCE) client (`albedo` profile):

- A third client, `albedo-cli`, is registered on startup, for the `albedo-cli` command-line tool. It
  has the same settings as `albedo-mobile`: public (no secret), Authorization Code + PKCE (`S256`) required,
  `authorization_code` and `refresh_token` grants only, rotating refresh tokens, no consent screen, and the shared
  token lifetimes.
- The tool opens `/oauth2/authorize` in the browser and receives the code on a loopback redirect,
  `http://127.0.0.1:<port>/callback`, on a port it picks at run time. For a registered loopback IP literal
  (`127.0.0.1` or `[::1]`) the port of the requested redirect URI is ignored (RFC 8252 section 7.3), so the one
  registered URI `http://127.0.0.1/callback` covers every port. Scheme, host, path and query must still match:
  `localhost`, other addresses, `https` and other paths are rejected. `prompt=login` and `prompt=none` work with
  these redirect URIs too.
- The code exchange, refresh and `POST /oauth2/revoke` send only `client_id` (plus `code_verifier` for the code
  exchange). Access tokens carry `aud=albedo-cli`, `roles` and `name`, so a resource server that should accept
  them must list `albedo-cli` among its audiences.
- `app.auth.cli.client-id` (env: `APP_AUTH_CLI_CLIENT_ID`, default: `albedo-cli`)
- `app.auth.cli.redirect-uris` (env: `APP_AUTH_CLI_REDIRECT_URIS`, comma separated, default:
  `http://127.0.0.1/callback`)
- `app.auth.cli.scopes` (env: `APP_AUTH_CLI_SCOPES`, default: `read,write`)
- Changed values are applied to the stored registration on the next start.

### Other settings

JWT signing key:

Access tokens are signed with a persistent RSA key so they survive restarts. Generate one with
`openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out jwt-signing-key.pem` (unencrypted PKCS#8,
at least 2048 bits) and keep it out of version control.

- `app.auth.jwt.rsa-private-key-file` (env: `AUTH_JWT_RSA_PRIVATE_KEY_FILE`): path to the PEM file. Preferred.
- `app.auth.jwt.rsa-private-key` (env: `AUTH_JWT_RSA_PRIVATE_KEY`): the PEM itself; literal `\n` sequences are
  accepted. Set the file or the inline value, not both.
- `app.auth.jwt.previous-rsa-key-file` / `app.auth.jwt.previous-rsa-key` (env: `AUTH_JWT_PREVIOUS_RSA_KEY_FILE` /
  `AUTH_JWT_PREVIOUS_RSA_KEY`): previous key during a rotation; published in `/oauth2/jwks`, never used to sign.
- `app.auth.jwt.generate-if-missing` (env: `AUTH_JWT_GENERATE_IF_MISSING`, default: `false`; `true` in the `dev`
  profile and in tests). Never honoured in the `prod` profile.
- `app.auth.jwt.generated-key-file` (env: `AUTH_JWT_GENERATED_KEY_FILE`, default: `./data/jwt-signing-key.pem`).
- With no key configured, startup fails unless `generate-if-missing` is `true` outside `prod`. Then a key is generated
  on the first start, saved to `generated-key-file` (owner-only on POSIX and ACL file systems), reused afterwards,
  and a warning is logged.
- The `kid` is the key's RFC 7638 thumbprint. The former HS256 setting
  `spring.security.oauth2.resource-owner.jwt.signing-key` is no longer used.
- See [`docs/05_JWT_Token_Generation_v1.md`](docs/05_JWT_Token_Generation_v1.md#signing-key) for rotation.

Multi-factor authentication (TOTP):

- `app.auth.mfa.encryption-key` (env: `APP_AUTH_MFA_ENCRYPTION_KEY`): Base64 of 32 random bytes, generated with
  `openssl rand -base64 32`. It encrypts the stored authenticator secrets (AES-256-GCM). Required outside the `dev`
  and `test` profiles: without it startup fails. A key that is set but is not Base64 of exactly 32 bytes (for
  example a copied placeholder) fails startup in every profile, `dev` included. Only a missing or empty key falls
  back, in `dev` and `test` only, to a publicly known development key, with a warning.
- Back the key up with the database and keep it out of version control. Changing or losing it makes every stored
  secret unreadable: users with MFA can then not sign in until an operator runs `local-user mfa-reset` for them.
- `app.auth.mfa.issuer` (env: `APP_AUTH_MFA_ISSUER`, default: `eXplosion`, `Albedo` with the `albedo` profile): the name
  authenticator apps show next to the account.

Notifications (Password Reset):

- `notification.email.enabled` (default: `false`)
- `notification.email.from-address` (env: `MAIL_FROM_ADDRESS`)
- `notification.email.subject` (default: `eXplosion password reset`, `Albedo Auth Password Reset` with the `albedo` profile)
- `notification.email.reset-url` (env: `PASSWORD_RESET_URL`, base URL that receives the token param)
- `notification.sms.enabled` (default: `false`)
- Spring Mail properties are present but commented; configure `spring.mail.*` and set `notification.email.enabled=true`
  to send emails.

Password policy:

- Registration and password reset require at least 12 characters, including an uppercase letter, a lowercase letter,
  a digit, and a special character. Whitespace is not allowed. Weak passwords receive a `400 Bad Request` response.

Public endpoint rate limiting:

- Registration and password-reset initiation are limited per client IP to 5 requests per minute by default. Exceeded
  limits return `429 Too Many Requests` with a `Retry-After` header and a generic error message.
- Configure the limit with `APP_AUTH_RATE_LIMIT_MAX_REQUESTS` and `APP_AUTH_RATE_LIMIT_WINDOW` (an ISO-8601 duration,
  such as `PT1M`). Limits are in-memory and reset when the application restarts; deployments with multiple instances
  should use a shared edge/API gateway limiter for cluster-wide enforcement.
- Behind a reverse proxy, the client IP comes from `X-Forwarded-For` only when the immediate peer matches
  `server.tomcat.remoteip.internal-proxies` (env: `APP_AUTH_TRUSTED_PROXIES`, a Java regular expression matched
  against the whole peer IP; default: loopback only, `127\.\d+\.\d+\.\d+|0:0:0:0:0:0:0:1|::1`; empty trusts no
  peer). The right-most `X-Forwarded-For` entry that is not a trusted proxy is the client. From a trusted proxy,
  `X-Forwarded-Proto` also sets the request scheme (`https` implies port 443), which affects absolute redirects such
  as the login page; the token issuer stays `app.auth.issuer`. `X-Forwarded-Host` and `X-Forwarded-Port` are
  ignored (`server.tomcat.remoteip.host-header` and `port-header` are empty), so redirects use the `Host` header the
  proxy sends. `X-Real-IP` is not read.
- The proxy must overwrite or append to `X-Forwarded-For` with the address it received the request from (Nginx:
  `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`) and should send `X-Forwarded-Proto`. Trust only
  the proxy's own address: in Docker, give the proxy a fixed IP and do not trust the whole network, because traffic
  to a published port can arrive from the network's gateway address.

Account lockout:

- Failed sign-in attempts are tracked per user. After 5 failures, the account is locked for 15 minutes.
- Wrong two-step sign-in codes count as failures too. For an account with two-step sign-in, only a completed sign-in
  (password and code) resets the count.
- A successful login resets the failure count. An expired lockout is cleared on the next authentication attempt.
- Each rejected sign-in request counts once, through the password grant and the hosted form alike. The password
  grant answers a wrong password and a locked account alike with
  `400 {"error":"invalid_grant"}`.
- Lock times are stored and checked in UTC with the application clock, so the server's time zone does not matter.
- Configure the threshold with `APP_AUTH_ACCOUNT_LOCKOUT_MAX_FAILED_ATTEMPTS` and duration with
  `APP_AUTH_ACCOUNT_LOCKOUT_DURATION` (ISO-8601 duration, such as `PT15M`).

Actuator:

- `management.endpoints.web.exposure.include=mappings` (exposes mappings endpoint)

### Database migrations

Flyway applies the versioned scripts in `auth-api/src/main/resources/db/migration` on startup, before JPA starts;
Hibernate only validates the entities against the result (`ddl-auto=validate`) and never changes the schema.

- An empty database runs every script, starting with `V1__baseline.sql` (entity, Envers audit and Authorization
  Server tables).
- A database created before Flyway (by `ddl-auto=update` and the Authorization Server schema scripts) has the `V1`
  tables but no `flyway_schema_history`. `spring.flyway.baseline-on-migrate=true` with `baseline-version=1` records
  it as version 1 without running `V1`, then applies the later scripts.
- Baselining does not check the existing tables. A database last started by a build older than the current one can
  miss columns: one from release v0.1.0 (production) or any build before the pen name (#49) lacks
  `users.display_name`, `users_aud.display_name` and `users_aud.display_name_mod`.
  `V2__reconcile_pre_flyway_schemas.sql` adds them when they are missing and does nothing otherwise.
- Before the first Flyway deploy, back the database up and compare its schema with `V1` (the dump check in the
  migration guide); anything other than the pen name columns needs its own fix first.
- To change the schema, change the entity and add `V<next>__<description>.sql`; never edit a merged script.

See [`docs/13_Database_Migrations_v1.md`](docs/13_Database_Migrations_v1.md) for the baseline reasoning, the
pre-upgrade check, and how to write and test a migration.

## Role model

Roles are independent, non-overlapping permissions. No role implies another, so a person needs all three roles to
hold all three sets of rights.

- `ROLE_USER` — reader rights (enforced by the novels service); in auth, an ordinary account.
- `ROLE_EDITOR` — writer rights (enforced by the novels service).
- `ROLE_ADMIN` — administration only: user management and role-request approval. It does not include editor or
  reader rights.

Registration grants `ROLE_USER` only. An account becomes a writer when an admin approves its role request;
approval adds `ROLE_EDITOR` and keeps the account's other roles. Only `ROLE_EDITOR` can be requested. An admin can also
grant or revoke any of the three roles and enable or disable accounts under `/admin/users`. Details are in
`docs/04_Roles_and_Permissions_v1.md`.

## Security Overview

- `/admin/**` requires `ROLE_ADMIN`; `/user/**` requires any authenticated user account; `/public/**` is accessible
  without authentication. See `BasicAuthWebSecurityConfiguration`.
- `/admin/**` and `/user/**` accept bearer access tokens only. They are stateless and do not accept HTTP Basic
  credentials or the hosted-login session cookie, so a browser cannot be made to call them with ambient credentials
  (no CSRF exposure). Tokens issued to an OAuth client itself (`client_credentials`) are not accounts and are refused
  on `/user/**`; usernames equal to a registered client id cannot be registered.
- `GET /user/{username}` returns an account record only to that account or to a `ROLE_ADMIN`; other callers get
  `403`. Account records never include the password.
- OAuth2 Authorization Server is configured in `AuthorizationServerConfiguration` with registered client details sourced
  from properties. On startup, it writes the client to the database if not present.
- Two-step sign-in (TOTP, RFC 6238) is optional per account. For an account that has it, every password sign-in
  asks for a code: the password grant needs `mfa_code`, the hosted `/login` form continues to `/login/mfa`, and a
  social login linked to the account also stops at `/login/mfa`. HTTP Basic credentials of such an account are
  refused (`401`). A recovery code can stand in for an authenticator code once.
- Wrong codes count toward the account lockout like wrong passwords, and `POST /login/mfa` is rate limited per client
  IP. A code is accepted only once (replay protection). Enabling MFA revokes the account's refresh tokens and login
  sessions. Details are in `docs/07_Security_Considerations_v1.md`.
- CORS is enabled with `*` for origins, headers, and methods by default. Harden this for production.

## REST Endpoints (selected)

Public (no auth):

- `POST /public/change-password/` — Change password given a `PasswordChangeDto`
- `GET /public/user/{username}/reset-password` — Initiate a password reset (sends notification)
- `POST /public/user/register` — Register a new user with `UserDto` (`emailAddress` required; `409` if the username
  or email address is taken)

User (any authenticated account):

- `GET /user/{username}` — Fetch an account record (`UserDto`); the account itself or `ROLE_ADMIN` only
- `GET /user/me` — The caller's own account (`AccountDto`, including `displayName`)
- `PATCH /user/me` — Update `displayName`, `firstName`, `lastName` or `emailAddress` (`409` if the email is taken)
- `PUT /user/me/password` — Change the password with `{currentPassword, newPassword}`; revokes all refresh tokens
- `GET /user/me/mfa` — Two-step sign-in status: `{enabled, enabledAt, recoveryCodesRemaining}`
- `POST /user/me/mfa/setup` — Start setup with `{currentPassword}`; returns `{secret, otpauthUri}` (a new pending
  secret replaces an older one); `409` when already enabled
- `POST /user/me/mfa/enable` — Confirm with `{code}`; returns `{recoveryCodes}` (10 codes, shown once) and revokes
  the account's refresh tokens, stored authorizations and login sessions (issued access tokens stay valid until they
  expire); `400` for a wrong code, `409` without a pending setup or when already enabled. Enabling and the token
  revocation commit together: if the revocation fails, MFA stays off
- `POST /user/me/mfa/disable` — Turn it off with `{currentPassword, code}` (authenticator or recovery code); `204`
- `POST /user/me/mfa/recovery-codes` — Replace the recovery codes with `{currentPassword, code}` (authenticator code
  only); returns 10 new codes
- In the MFA calls a wrong current password answers `403` (as `PUT /user/me/password`) and counts toward the
  lockout; a wrong code answers `400` and, in disable and recovery-codes, also counts toward the lockout; a locked
  account gets `403`. A missing field answers `400`, and MFA in the wrong state `409`. Responses that carry
  the secret or codes are sent with `Cache-Control: no-store`.
- `POST /user/role-requests` — Request `ROLE_EDITOR`
- `GET /user/role-requests/me` — List the caller's own role requests
- `POST /user/logout` — Revoke the caller's tokens

Admin (`ROLE_ADMIN` only):

- `GET /admin/promotions` — List role requests, optionally filtered by `status`
- `POST /admin/promotions/{id}/approve` — Add `ROLE_EDITOR` to the requesting account
- `POST /admin/promotions/{id}/reject` — Reject the request; roles are unchanged
- `GET /admin/users` — List accounts; `query`, `role`, `enabled`, `page` and `size` parameters
- `GET /admin/users/{username}` — Fetch one account (`AdminUserDto`)
- `PUT /admin/users/{username}/roles/{role}` — Grant `ROLE_USER`, `ROLE_EDITOR` or `ROLE_ADMIN`
- `DELETE /admin/users/{username}/roles/{role}` — Revoke a role
- `PUT /admin/users/{username}/enabled` — Enable or disable the account with `{"enabled": true|false}`
- `DELETE /admin/users/{username}/mfa` — Reset two-step sign-in for a user who lost the authenticator and the
  recovery codes: removes the secret, a pending setup and the recovery codes, revokes the account's refresh tokens
  and ends its login sessions; returns the updated `AdminUserDto` (`mfaEnabled: false`). `404` unknown account;
  `409` when the account has neither two-step sign-in nor a pending setup, or is the administrator's own (which goes
  through the self-service disable). The user then signs in with the password alone and can set it up again

`AdminUserDto` includes `mfaEnabled` (two-step sign-in on) and `locked` (failed-login lockout in force).

The last enabled `ROLE_ADMIN` account cannot be disabled or lose `ROLE_ADMIN` (`409`). Request and response details
are in `docs/04_Roles_and_Permissions_v1.md`.

Hosted login:

- `GET /login` and `POST /login` — Sign-in form (CSRF protected)
- `GET /login/mfa` and `POST /login/mfa` — Second step for an account with two-step sign-in. After a correct
  password the session is not signed in yet; it holds a pending step for 5 minutes and redirects here. The form
  posts `code` (authenticator or recovery code) with the `_csrf` token. A correct code rotates the session id,
  signs in and continues to the saved request (for example `/oauth2/authorize`); a wrong code shows the form again
  with `401`; an expired step, or one whose account changed its password meanwhile, redirects to `/login?expired`;
  a locked or disabled account to `/login?error`; when MFA was turned off or reset meanwhile, the step ends with a
  redirect to `/login` and no failure is counted.

Authorization Server (standard endpoints, base at `/oauth2` with issuer configured):

- `/oauth2/authorize` — Authorization endpoint
- `/oauth2/token` — Token endpoint. For the password grant of an account with two-step sign-in, add the form
  parameter `mfa_code` (authenticator or recovery code). The password is checked first: a wrong password, an
  unknown account and a locked or disabled account all answer `400 {"error":"invalid_grant"}` (RFC 6749 section
  5.2), with nothing that tells a locked account from a wrong password. Without the code the answer is
  `400 {"error":"mfa_required"}`; a wrong code answers `400 {"error":"invalid_mfa_code"}` and counts as a failed
  attempt. The client sends username, password and `mfa_code` again in one request.
- `/oauth2/jwks` — JWKS endpoint

### Authorization request parameters

Besides the standard OAuth 2.0 parameters, `/oauth2/authorize` honours these OpenID Connect parameters for every
client, whether or not the `openid` scope is requested:

- `prompt=login` — Ends the browser's hosted login session (a signed-in session is invalidated; a session nobody is
  signed in to is kept) and shows `/login`, even when the user is already signed in. After a successful sign-in the original request continues with the same `state`,
  `redirect_uri` and PKCE challenge, and the code is issued to the user who just signed in. The resumed request no
  longer carries `prompt`, so it does not ask for a login again.
- `max_age=0` — Same as `prompt=login`. Other `max_age` values are accepted but not enforced.
- `prompt=none` — Never shows the login page. Without a usable login session (none, or one expired by a password
  change), or together with `max_age=0`, the browser is redirected to the redirect URI with `error=login_required`
  (and `state`). `none` combined with another prompt value is an `invalid_request`.
- A repeated `prompt` or `max_age` parameter is an `invalid_request`.
- Prompt values are case-sensitive. Unknown values, including `consent`, `select_account` and upper-case spellings
  such as `LOGIN`, are ignored; consent is not required for the Albedo clients.
- Parameters are read like the authorization endpoint reads them: from the query string for `GET`, and from the
  form body for `POST`. A forced login resumes as a `GET` with exactly those parameters minus `prompt` and
  `max_age`. A `POST` that sends the same parameter in both the query string and the body is rejected with `400`.

These parameters apply only when the `client_id` and `redirect_uri` are registered (the `redirect_uri` may be omitted
when the client has a single one). Otherwise the request is left to the authorization endpoint, which returns its
usual error without ending the session. `prompt=login` signs the browser out of the hosted login page, so a link to
it from any site can do the same; the user only has to sign in again.

Note: The exact well-known endpoints depend on the Authorization Server defaults and the configured issuer. Provider
settings are built with the `app.auth.issuer` property.

## Example Requests

IntelliJ HTTP client file `api.http` contains ready-to-run examples. You can also use curl:

1) Register a user:

```
curl -X POST http://localhost:8080/public/user/register \
  -H 'Content-Type: application/json' \
  -d '{
        "username": "alice",
        "password": "Password123!",
        "email": "alice@example.com"
      }'
```

2) Change password:

```
curl -X POST http://localhost:8080/public/change-password/ \
  -H 'Content-Type: application/json' \
  -d '{
        "username": "alice",
        "oldPassword": "Password123!",
        "newPassword": "NewPassword456!"
      }'
```

3) Request password reset:

```
curl http://localhost:8080/public/user/alice/reset-password
```

4) Get your own account record (bearer token from the password grant):

```
ACCESS_TOKEN=$(curl -s -u albedo-client:albedo-secret \
  -d 'grant_type=password' -d 'username=alice' -d 'password=NewPassword456!' -d 'scope=read' \
  http://localhost:8080/oauth2/token | sed -E 's/.*"access_token":"([^"]+)".*/\1/')
curl -H "Authorization: Bearer $ACCESS_TOKEN" http://localhost:8080/user/alice
```

5) Get token via Client Credentials:

```
CLIENT_ID=albedo-client
CLIENT_SECRET=albedo-secret
curl -u "$CLIENT_ID:$CLIENT_SECRET" \
  -d 'grant_type=client_credentials' \
  -d 'scope=read' \
  http://localhost:8080/oauth2/token
```

## Modules Overview

- `auth-api`
    - Spring Boot application class: `AuthApplication`
    - Config: `AuthorizationServerConfiguration` (OAuth2 AS), `BasicAuthWebSecurityConfiguration` (security & CORS)
    - Controllers: `PublicController`, `UserController`
    - Services: `UserService`, `PasswordService` (with `impl`), notifications under `service/notification`
    - Resources: `application.properties`, `application-dev.yaml`, banner, etc.

- `auth-data`
    - Entities: `User`, `UserRole`, `PasswordChangeRequest`
    - Repositories: `UserRepository`, `UserRoleRepository`, `PasswordResetRequestRepository`

- `auth-client`
    - DTOs: `UserDto`, `PasswordChangeDto`, `ErrorDto`, etc.
    - Exceptions: `BadRequestException`, `ForbiddenException`, `NotFoundException`, `UnauthorizedException`
    - Utilities: `PasswordTools`

## Development Notes

- Default password encoder: `BCryptPasswordEncoder(8)`
- Model mapping via `org.modelmapper:modelmapper`
- ID encoding utilities via `org.sqids:sqids`
- Logging level defaults to INFO; tweak via `logging.level.*` in properties

## Testing

Run tests (if present):

```
./gradlew test
```

The suite runs on H2. `application-test.properties` activates the `albedo` profile, since most integration tests
use the Albedo clients; `ConfiguredClientsIntegrationTest` runs without it. `FlywayMigrationMySqlIntegrationTest` also starts a MySQL 8.0 container with Testcontainers to
test the migrations; it is skipped when no Docker daemon is available.

## Deployment

- Build a bootable jar from `auth-api` if you prefer:

```
./gradlew :auth-api:bootJar
```

The jar will be in `auth-api/build/java/libs/` (custom `buildDir` is set to `build/java`).

- Configure environment variables for the target environment (database, issuer, OAuth2 clients, JWT signing key,
  mail) and start the app with your process manager/container. Every profile except `dev` requires
  `AUTH_JWT_RSA_PRIVATE_KEY_FILE` or `AUTH_JWT_RSA_PRIVATE_KEY`.
- Albedo deployments activate the `albedo` profile next to the environment profile (for example
  `SPRING_PROFILES_ACTIVE=prod,albedo`) and set `APP_AUTH_CLIENT_SECRET`; without the profile no client is
  registered. See [Albedo profile](#albedo-profile).

## Documentation

See the `docs/` directory for detailed guides:

- `01_Introduction_v1.md`
- [`02_System_Architecture_v1.md`](docs/02_System_Architecture_v1.md): architecture diagrams (components, filter chains, token flows, data stores)
- `03_User_Registration_v1.md`
- `04_Roles_and_Permissions_v1.md`
- `05_JWT_Token_Generation_v1.md`
- `06_Password_Reset_v1.md`
- `07_Security_Considerations_v1.md`
- `08_Implementation_Details_v1.md`
- `09_Testing_v1.md`
- `10_Deployment_v1.md`
- `11_Social_Login_v1.md`
- [`12_Security_Scanning_v1.md`](docs/12_Security_Scanning_v1.md): CI security scans, gate policy, and false-positive handling
- [`13_Database_Migrations_v1.md`](docs/13_Database_Migrations_v1.md): Flyway migrations, baselining existing databases, and adding a migration

## Remaining Tasks

Pending tasks and future improvements are tracked as
[GitHub issues](https://github.com/pulbhaba/eXplosion/issues).

## License

This project is licensed under the terms of the `LICENSE` file included in this repository.

## Environment & Compatibility

- Java 17 is required. The root `build.gradle` sets the toolchain for all subprojects:
    - `java.toolchain.languageVersion = JavaLanguageVersion.of(17)`.
    - No toolchain resolver is configured, so a JDK 17 must be installed where Gradle can find it. Gradle itself may
      run on a newer JDK (CI runs it on JDK 21) and still compiles and tests with the JDK 17 toolchain.
- The container image (`auth-api/Dockerfile`) builds with `eclipse-temurin:17-jdk` and runs on
  `eclipse-temurin:17-jre-alpine`, with `apk upgrade` applied to pick up Alpine security fixes.
- Spring Boot 3.5.x baseline. Notable implications compared to older Boot 2.x line:
    - Jakarta namespace (`jakarta.*`) for JPA/Servlet APIs.
    - Spring Authorization Server 1.5.x and Spring Security 6.5.x, versions managed by the Spring Boot BOM.
    - MySQL driver artifact is `com.mysql:mysql-connector-j`.
- Tested with Gradle Wrapper as included in the repo; prefer `./gradlew` over a local Gradle install.

### Upgrade notes: Spring Boot 3.3 to 3.5 (#59)

- No configuration properties used by this service were renamed or removed; existing environment variables keep working.
- Spring Boot 3.4+ enables graceful shutdown by default: on `SIGTERM` the server stops accepting requests and waits for
  in-flight requests (up to `spring.lifecycle.timeout-per-shutdown-phase`, 30s) before exiting.
- Spring Authorization Server 1.5 and Spring Security 6.5 keep the existing endpoints, token formats, and client
  settings. The custom `password` grant still works but its `AuthorizationGrantType.PASSWORD` constant and
  `OAuth2AuthorizationServerConfiguration.applyDefaultSecurity` are deprecated for removal in the next major line.
- Hibernate 6.6 and MySQL Connector/J 9 come with the new baseline. Schema changes now go through Flyway migrations
  (#64); see [Database migrations](#database-migrations).
- JUnit versions are managed by the Spring Boot BOM (JUnit 5.12); test runs need `junit-platform-launcher` on the test
  runtime classpath, which the root `build.gradle` declares.
- `auth-api/build.gradle` overrides Tomcat, Netty, Jackson, and BouncyCastle versions for CVE fixes; see
  `docs/12_Security_Scanning_v1.md`.

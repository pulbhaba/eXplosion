# 15. Configuration and Deployment Reference

This page is the full reference for configuring, running and deploying eXplosion. The
[README](../README.md) has the short version.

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

## Run Locally

From the project root, run the API app:

```
./gradlew :auth-api:bootRun
```

The application starts by default on `http://localhost:8080`. The `albedo` profile (from the albedo-auth overlay, not the jar) registers the Albedo OAuth
clients (see [OAuth clients](#oauth-clients)); without it no client is registered.

This needs a local MySQL server with the `auth` database (see Prerequisites).

### Run with Docker Compose

The local Docker Compose stack lives in the
[`albedo-infrastructure`](https://github.com/pulbhaba/albedo-infrastructure)
repository, so this repository has no Compose file of its own. The stack runs
MySQL, auth-api, novels-api, and the frontend. It runs the eXplosion release
pinned in the [albedo-auth](https://github.com/pulbhaba/albedo-auth) overlay, not
this source. The albedo-infrastructure README shows how to point it at a source
checkout.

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
  `SPRING_PROFILES_ACTIVE` must include `albedo` (for example `dev,albedo`) and the
  [albedo-auth](https://github.com/pulbhaba/albedo-auth) overlay must sit in `./config/`: the Albedo clients and branding come from it, and the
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
- To try code changed here, first point auth-api at this checkout with the
  `docker-compose.override.yml` from the albedo-infrastructure README, then run
  `docker compose up --build -d auth-api` from `infrastructure/`. Without the
  override, that command builds the pinned release again.

Smoke check, with the default `AUTH_HOST_PORT=8080`:

```
docker compose ps
curl -s http://localhost:8080/oauth2/jwks
curl -s -u albedo-client:albedo-secret -d 'grant_type=client_credentials' -d 'scope=read' \
  http://localhost:8080/oauth2/token
```

`docker compose ps` shows `albedo-mysql` as healthy and `auth-api` as running.
The JWKS endpoint returns one RSA key, and the token request returns an
`access_token`. Create an admin account with `local-user` as described in
[Local user administration](16_API_and_Administration_Reference_v1.md#local-user-administration).

On startup, the configured roles (see [Roles](#roles)) are inserted via a `CommandLineRunner` (`AuthApplication`).

## Configuration

Most configuration lives in `auth-api/src/main/resources/application.properties` (plus `application-dev.yaml`; Albedo's settings are not in the jar, see [Albedo profile](#albedo-profile)). You can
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
| `post-logout-redirect-uris` | Comma separated. Used by OpenID Connect end-session (`/connect/logout`). |
| `scopes` | Comma separated. |
| `audiences` | Comma separated `aud` values of the client's access tokens. Empty: the client id alone. |
| `subject-type` | `opaque` (default): tokens' `sub` is the account's immutable opaque subject. `username`: the username, as before (the `albedo` profile's choice). See [Subject](05_JWT_Token_Generation_v1.md#subject). |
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

Everything specific to Albedo lives in the [albedo-auth](https://github.com/pulbhaba/albedo-auth) repository, an overlay that pins an eXplosion
release and is not part of the eXplosion jar. It places `config/application-albedo.properties`,
`config/application-dev.properties` and `config/albedo-banner.txt` next to the jar; Spring Boot loads `./config/`
relative to the working directory (or use `--spring.config.additional-location=<dir>/`). Activate the profile next to
the environment profile, for example `SPRING_PROFILES_ACTIVE=dev,albedo` or `prod,albedo`. It configures the three Albedo clients below, the
MFA issuer `Albedo`, the password-reset subject `Albedo Auth Password Reset`, and the Albedo banner. The existing
environment variables keep their meaning under it:

- `app.auth.client-id` (env: `APP_AUTH_CLIENT_ID`, default: `albedo-client`)
- `app.auth.client-secret` (env: `APP_AUTH_CLIENT_SECRET`): required. Only the overlay's dev file falls back to the
  development secret `albedo-secret` (`app.auth.albedo.dev-client-secret`, active with the `dev` profile); without the variable and outside `dev`,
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
  [Authorization request parameters](16_API_and_Administration_Reference_v1.md#authorization-request-parameters)).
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

### Roles

`ROLE_ADMIN` and `ROLE_USER` always exist. A deployment adds its own roles, and the roles an account may request,
with `app.auth.roles[<i>].*`:

| Property | Default | Meaning |
| --- | --- | --- |
| `app.auth.roles[<i>].name` | required | `ROLE_` followed by upper-case letters, digits or underscores, at most 64 characters. |
| `app.auth.roles[<i>].description` | empty | What the role grants. |
| `app.auth.roles[<i>].requestable` | `false` | Whether an account may request the role (`POST /user/role-requests`) and an admin may approve it. |
| `app.auth.roles[<i>].assignable` | `true` | Whether an admin may grant and revoke the role under `/admin/users`. |

An entry named `ROLE_ADMIN` or `ROLE_USER` overrides the description of that core role; it does not remove it.
Startup fails on a malformed or duplicate name. A role that is not defined is refused with a `400` that lists the
defined roles, wherever it appears: admin grant, revoke and list filter, role requests, account creation and the
`local-user` command (which also takes the short form, `reviewer` for `ROLE_REVIEWER`).

```
app.auth.roles[0].name=ROLE_REVIEWER
app.auth.roles[0].description=Reviews submissions
app.auth.roles[0].requestable=true
```

Stored role names and the `roles` claim of tokens are plain role names, as before. The `albedo` profile defines
`ROLE_EDITOR` (requestable) and `ROLE_POWER_USER` (reserved: not requestable, not assignable) and the Albedo
descriptions of `ROLE_ADMIN` and `ROLE_USER`; without it those two Albedo roles do not exist. Accounts that already
hold a role that is no longer defined keep it in the database and in their tokens, but the role can no longer be
granted or requested.

The role columns changed from MySQL `enum` to `varchar(64)` in migration `V7__roles_as_strings.sql`; no data changes.

**Migration note for `auth-client` consumers (#94).** `com.akbo.auth.dto.Role` is now a final class of `String`
constants (`ROLE_ADMIN`, `ROLE_USER`, and the deprecated `ROLE_EDITOR` and `ROLE_POWER_USER`) instead of an enum.
The DTO fields that held it (`UserDto.roles`, `AccountDto.roles`, `AdminUserDto.roles`,
`RoleUpdateRequestDto.requestedRole`, `RoleUpdateRequestCreateDto.requestedRole`) are now `String`; their JSON is
unchanged. Code that used the enum type (`Role.valueOf`, `Role.values()`, `getRoleName()`, `EnumSet<Role>`) must use
role name strings; `Role.ROLE_ADMIN` and the other constants remain usable as strings. No Albedo service in this
workspace depended on the enum.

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
- See [`05_JWT_Token_Generation_v1.md`](05_JWT_Token_Generation_v1.md#signing-key) for rotation.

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

Login sessions (hosted login; see [`14_Operations_v1.md`](14_Operations_v1.md#login-sessions)):

- Stored in the database by Spring Session JDBC (tables from `V6__spring_session.sql`), shared by all replicas.
- `server.servlet.session.timeout` (env: `APP_AUTH_SESSION_TIMEOUT`, default: `30m`): idle time after which a
  session ends.
- `server.servlet.session.cookie.name` (env: `APP_AUTH_SESSION_COOKIE_NAME`, default: `SESSION`).
- `server.servlet.session.cookie.secure` (env: `APP_AUTH_SESSION_COOKIE_SECURE`, default: empty, which marks the
  cookie `Secure` exactly when the request is HTTPS, including `X-Forwarded-Proto: https` from a trusted proxy).
- `server.servlet.session.cookie.same-site` (env: `APP_AUTH_SESSION_COOKIE_SAME_SITE`, default: `lax`; `strict`
  breaks the social-login callback, `none` requires `Secure`). The cookie is always `HttpOnly`.
- `spring.session.jdbc.cleanup-cron` (env: `APP_AUTH_SESSION_CLEANUP_CRON`, default: `0 * * * * *`): when expired
  sessions are deleted; `-` disables it on that instance.
- `spring.session.jdbc.initialize-schema=never`: Flyway owns the session tables.

Notifications (Password Reset):

- `notification.email.enabled` (default: `false`)
- `notification.email.from-address` (env: `MAIL_FROM_ADDRESS`)
- `notification.email.subject` (default: `eXplosion password reset`, `Albedo Auth Password Reset` with the `albedo` profile)
- `notification.email.reset-url` (env: `PASSWORD_RESET_URL`, base URL that receives the token param)
- `notification.sms.enabled` (default: `false`)
- Spring Mail properties are present but commented; configure `spring.mail.*` and set `notification.email.enabled=true`
  to send emails.

Password reset (see [`06_Password_Reset_v1.md`](06_Password_Reset_v1.md#hosted-pages)):

- `app.auth.password-reset.link-base-url` (env: `APP_AUTH_PASSWORD_RESET_LINK_BASE_URL`, default:
  `${notification.frontend-url}/password-reset`): the page the emailed link opens; the key is appended as a path
  segment. For the hosted page, use this service's own address with `/password-reset`.
- `app.auth.password-reset.sign-in-link` (env: `APP_AUTH_PASSWORD_RESET_SIGN_IN_LINK`, default: `false`): shows "Forgot
  your password?" on the hosted sign-in page. Turn it on once a notification provider and `link-base-url` are set.
- `app.auth.password-reset.sign-in-url` (env: `APP_AUTH_PASSWORD_RESET_SIGN_IN_URL`, default: `/login`): where the
  hosted page leads after a reset. A path of this service, or an application's address.

Direct visits:

- `app.auth.application-sign-in-url` (env: `APP_AUTH_APPLICATION_SIGN_IN_URL`, default: empty): the application's
  address that starts a sign-in, for example `https://app.example.com/auth/login`. `GET /`, and `GET /login` with no
  application waiting, redirect there. It must be an absolute `http` or `https` address, or startup fails. Use an
  address that leads on to `/oauth2/authorize`, not this service's own `/login`. `/login?logout`, and end-session
  without a `post_logout_redirect_uri`, then show that the person is signed out, with a link to this address. Empty
  changes nothing: a direct visitor signs in and ends on `/`, which is `404`.

Email verification and social account linking (#93; see
[`07_Security_Considerations_v1.md`](07_Security_Considerations_v1.md#email-verification) and
[`11_Social_Login_v1.md`](11_Social_Login_v1.md#account-linking-policy)):

- `app.auth.email-verification.token-ttl` (env: `APP_AUTH_EMAIL_VERIFICATION_TOKEN_TTL`, default: `PT24H`): how long
  a verification link stays valid.
- `app.auth.email-verification.resend-interval` (env: `APP_AUTH_EMAIL_VERIFICATION_RESEND_INTERVAL`, default:
  `PT1M`): shortest time between two links of one account (`429` otherwise).
- `app.auth.email-verification.link-base-url` (env: `APP_AUTH_EMAIL_VERIFICATION_LINK_BASE_URL`, default:
  `${notification.frontend-url}/verify-email`): the page the link opens; the token is appended as a path segment.
  The page posts it to `POST /public/email-verification`.
- `notification.email.verification.subject` (env: `NOTIFICATION_EMAIL_VERIFICATION_SUBJECT`, default: `eXplosion
  email verification`, `Albedo Auth Email Verification` with the `albedo` profile) and
  `notification.email.verification.body-template` (`%s`: the recipient's first name or username, then the link):
  the message sent by the active email provider.
- `app.auth.social.linking-policy` (env: `APP_AUTH_SOCIAL_LINKING_POLICY`, default: `verified-email`): `never`,
  `verified-email` or `verified-provider-email`. `verified-provider-email` is the closest to the behaviour before
  #93. The `albedo` profile does not enable social login and does not set it.
- `app.auth.social-login.providers.<id>.trust-email-verified` (default: `true` for `google`, `false` otherwise):
  whether the provider's `email_verified` claim counts.

Password policy:

- Registration and password reset require at least 12 characters, including an uppercase letter, a lowercase letter,
  a digit, and a special character. Whitespace is not allowed. Weak passwords receive a `400 Bad Request` response.

Public endpoint rate limiting:

- Registration, password-reset initiation and email verification (`POST /public/email-verification`) are limited per client IP to 5 requests per minute by default. Exceeded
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

- Only `health`, `metrics` and `prometheus` are exposed (`management.endpoints.web.exposure.include`). The health
  endpoints (`/actuator/health`, `/actuator/health/liveness`, `/actuator/health/readiness`) are anonymous and
  return the status only; `metrics` and `prometheus` need `ROLE_ADMIN`. See
  [`14_Operations_v1.md`](14_Operations_v1.md).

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

See [`13_Database_Migrations_v1.md`](13_Database_Migrations_v1.md) for the baseline reasoning, the
pre-upgrade check, and how to write and test a migration.

## Production-required settings

With the `prod` profile active (for example `SPRING_PROFILES_ACTIVE=prod` or `prod,albedo`) the service checks its
configuration before it creates any other bean (`ProductionReadinessCheck`) and refuses to start when a development
fallback is still in place. The check is tied to the `prod` profile because an operator sets it on purpose to mark a
real deployment; a start without any profile is not blocked. It collects every failure and stops once, with a message
that lists each failed setting by property name and environment variable. Secret values are never printed.

Required, and the failure each rule reports:

| Setting (environment variable) | Rule |
| --- | --- |
| `app.auth.jwt.rsa-private-key-file` (`AUTH_JWT_RSA_PRIVATE_KEY_FILE`) or `app.auth.jwt.rsa-private-key` (`AUTH_JWT_RSA_PRIVATE_KEY`) | A signing key is configured. |
| `app.auth.jwt.generate-if-missing` (`AUTH_JWT_GENERATE_IF_MISSING`) | Not `true`: a generated key is a development fallback. |
| `app.auth.mfa.encryption-key` (`APP_AUTH_MFA_ENCRYPTION_KEY`) | Set, and not the publicly known development key. |
| `spring.security.client.secret` (`ENCRYPT_SECRET`) and `spring.security.client.salt` (`ENCRYPT_SALT`) | Set to random values of your own, not `enc-secret` / `enc-salt` or the dev profile's values. |
| `spring.datasource.password` (`SPRING_DATASOURCE_PASSWORD`) | Not the default `test_pass`. |
| `app.auth.cors.allowed-origins` (`APP_AUTH_CORS_ALLOWED_ORIGINS`) | No `*`; not empty while a browser client is configured. |
| `app.auth.clients[<i>].secret` of each confidential client | At least 16 characters and not a known development value (`albedo-secret`, `test-secret`, `secret`, `password`, `changeme`, or `app.auth.albedo.dev-client-secret`). |

A browser client is a public client with at least one `http` or `https` redirect URI. A custom-scheme redirect (a
mobile app, for example `org.akbo.albedo.novels:/oauth2redirect`) does not make a client a browser client, and neither
does a loopback redirect (`127.0.0.1`, `[::1]`, `localhost`), which is how a command-line tool receives the code. A
confidential client never counts. The wildcard origin keeps one message, shared with the CORS configuration, which
still refuses it as a second line of defence; the JWT key loader and the MFA key check also stay in place.

Not checked by the startup check: the social provider client secrets. The placeholder values of
`application-social.properties` only apply when the `social` profile is active; set every provider secret there.

### Protected storage and rotation

Keep every secret below out of version control, images and logs. Inject it from a secret store (Docker or Kubernetes
secrets, a cloud secret manager) as a file or environment variable readable by the service user only, and restrict
who can read it.

- **MFA encryption key** (`APP_AUTH_MFA_ENCRYPTION_KEY`). Back it up next to, but separately from, the database
  backup: a dump plus this key reveals every authenticator secret. There is no automatic re-encryption, so the key
  cannot be rotated in place: replacing it makes every stored secret unreadable. To rotate, plan a maintenance
  window: set the new key, reset MFA for every enrolled account (`DELETE /admin/users/{username}/mfa`, or `local-user
  mfa-reset`) and have the users enrol again. Rotate it only if it may have leaked.
  Losing the key never bypasses MFA. Without the right key the service cannot decrypt an authenticator secret, so
  checking a TOTP code fails with an error and signing in is refused. Recovery codes are stored as HMAC values keyed
  from the key, so no recovery code matches either. Password-only sign-in is not offered to an account with MFA. The
  affected users re-enrol after an administrator resets their MFA; see
  [`07_Security_Considerations_v1.md`](07_Security_Considerations_v1.md#multi-factor-authentication-totp).
- **JWT signing key** (`AUTH_JWT_RSA_PRIVATE_KEY_FILE`). Rotate by deploying the new key as the current one and the
  old key as `AUTH_JWT_PREVIOUS_RSA_KEY_FILE`, then drop the previous key after the longest access-token lifetime;
  see [`05_JWT_Token_Generation_v1.md`](05_JWT_Token_Generation_v1.md#rotating-the-key). Rotate on a schedule and
  at once after a suspected leak. A file with owner-only permissions is preferred to the inline variable.
- **Social provider secrets** (`GOOGLE_CLIENT_SECRET`, `FACEBOOK_CLIENT_SECRET`, `GITHUB_CLIENT_SECRET`,
  `MICROSOFT_CLIENT_SECRET`). Create the new secret in the provider console, deploy it, then delete the old one. Most
  providers allow two secrets at once, so no sign-in fails.
- **Database password** (`SPRING_DATASOURCE_PASSWORD`). Use a dedicated database user with only the rights the service
  needs. To rotate, create the new password for that user (or a second user), deploy it, and retire the old one;
  connections open at that moment keep the old credentials until the pool recycles them.
- **Password-reset secret and salt** (`ENCRYPT_SECRET`, `ENCRYPT_SALT`) and **client secrets**
  (`APP_AUTH_CLIENT_SECRET` and the like). Changing the reset secret invalidates reset links already sent (they
  last 15 minutes by default). A client secret is stored hashed; change it in configuration and in the client
  together.

See also [Security Considerations](07_Security_Considerations_v1.md#production-required-settings).

## Deployment

- Build a bootable jar from `auth-api` if you prefer:

```
./gradlew :auth-api:bootJar
```

The jar will be in `auth-api/build/libs/` (`auth-api.jar`).

- Configure environment variables for the target environment (database, issuer, OAuth2 clients, JWT signing key,
  mail) and start the app with your process manager/container. Every profile except `dev` requires
  `AUTH_JWT_RSA_PRIVATE_KEY_FILE` or `AUTH_JWT_RSA_PRIVATE_KEY`. The `prod` profile also refuses to start with any
  development fallback; see [Production-required settings](#production-required-settings).
- Albedo deployments use the albedo-auth overlay and activate the `albedo` profile next to the environment profile (for example
  `SPRING_PROFILES_ACTIVE=prod,albedo`) and set `APP_AUTH_CLIENT_SECRET`; without the profile no client is
  registered. See [Albedo profile](#albedo-profile).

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
[`12_Security_Scanning_v1.md`](12_Security_Scanning_v1.md) for the gate
policy, local commands, and false-positive handling. The scan builds
`auth-api/Dockerfile`. The production image is built from
`infrastructure/docker/auth.Dockerfile` in `albedo-infrastructure`, so its OS
package results apply to production only while both runtime stages stay
aligned.

## Environment & Compatibility

- Java 17 is required. The root `build.gradle` sets the toolchain for all subprojects:
    - `java.toolchain.languageVersion = JavaLanguageVersion.of(17)`.
    - No toolchain resolver is configured, so a JDK 17 must be installed where Gradle can find it. Gradle itself may
      run on a newer JDK (CI runs it on JDK 21) and still compiles and tests with the JDK 17 toolchain.
- The container image (`auth-api/Dockerfile`) builds with `eclipse-temurin:17-jdk` and runs on
  `eclipse-temurin:17-jre-alpine`, with `apk upgrade` applied to pick up Alpine security fixes.
- Spring Boot 4.2.x baseline, with Spring Framework 7.1, Spring Security 7.2 and Spring Session 4.2, versions managed
  by the Spring Boot BOM:
    - The Authorization Server is part of Spring Security and has no version of its own.
    - JSON is read and written with Jackson 3 (`tools.jackson`). `spring.jackson.use-jackson2-defaults=true` keeps the
      JSON format of earlier releases.
    - Spring Boot 4 needs Gradle 8.14 or later; the wrapper uses 8.14.9.
    - MySQL driver artifact is `com.mysql:mysql-connector-j`.
- Tested with Gradle Wrapper as included in the repo; prefer `./gradlew` over a local Gradle install.

### Upgrade notes: Spring Boot 3.5 to 4.2

- The upgrade brings Spring Framework 7.1, which fixes CVE-2026-59282, CVE-2026-47889 and CVE-2026-59313. Spring
  Framework 6.2 has no open-source fix for them.
- Endpoints, token formats, error responses and client settings stay the same. No database migration is needed.
- `server.forward-headers-strategy` is now `server.request.header.forwarded.strategy`, and its value `native` is now
  `web-server`. The service sets the new name. A deployment that sets the old name as well (for example with
  `SERVER_FORWARD_HEADERS_STRATEGY`) does not start: rename it.
- Framework defaults that changed are set back in `application.properties` and the security configuration: full URLs in
  redirects, the challenges in `WWW-Authenticate`, the device authorization endpoints, the metrics of requests in
  progress, and the JSON format. The protected resource metadata endpoint that Spring Security 7 adds is not served.
- Refresh tokens and authorization codes issued by the previous release keep working.
- Login sessions of the previous release are read where possible. A session attribute that cannot be read counts as
  absent, so the user signs in again.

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
  [`12_Security_Scanning_v1.md`](12_Security_Scanning_v1.md).

# eXplosion

**eXplosion is a self-hosted authentication server and identity provider: an OpenID Connect and OAuth 2 authorization
server with PKCE, JWT access tokens, TOTP multi-factor authentication and social login, built on Spring Authorization
Server.**

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Latest release](https://img.shields.io/github/v/release/pulbhaba/eXplosion)](https://github.com/pulbhaba/eXplosion/releases)

eXplosion is an open-source auth service you run yourself. It signs users in, issues OAuth 2 access and refresh
tokens to your web apps, mobile apps, command-line tools and backend services, and manages the user accounts behind
them: registration, password reset, roles, two-step sign-in and administration. It is for teams that want their own
authentication server and user store instead of a hosted identity service, and that prefer a small Spring Boot
codebase they can read and extend over a large identity platform.

The stack is Java 17, Spring Boot 3.5, Spring Security 6.5 and Spring Authorization Server 1.5, with MySQL 8 for
storage and Flyway for schema migrations. eXplosion ships as a single executable JAR and a container image.

## Features

What the code does today:

**OAuth 2 authorization server**

- Authorization code flow with PKCE (`S256`) for public clients such as single-page apps, mobile apps and CLIs,
  including loopback redirect URIs on any port for native apps (RFC 8252).
- Client credentials grant for service-to-service calls, refresh tokens (rotated on every use for public clients),
  token revocation, and a resource-owner password grant kept for compatibility only: a client can use it only when
  `password` is in its grant types, and it is not part of any new setup.
- OAuth clients configured as a list in properties or environment variables, each with its own type
  (confidential or public), grant types, redirect URIs, scopes, audiences (`aud`) and token lifetimes. Clients are
  created or updated on startup.
- Per-client `subject-type` ([#87](https://github.com/pulbhaba/eXplosion/issues/87)): `sub` is an immutable opaque
  id by default, or the username (the `albedo` profile's choice); the `preferred_username` claim always carries the
  username. See [Subject](docs/05_JWT_Token_Generation_v1.md#subject).
- Hosted, CSRF-protected login page, with support for the `prompt=login`, `prompt=none` and `max_age=0` request
  parameters to force or skip a login.

**OpenID Connect**

- OpenID Connect provider ([#86](https://github.com/pulbhaba/eXplosion/issues/86)): discovery document
  (`/.well-known/openid-configuration`), signed ID tokens, the `/userinfo` endpoint and RP-initiated logout
  (`/connect/logout`). See [OpenID Connect](docs/17_OpenID_Connect_v1.md).

**Tokens and keys**

- Signed JWT access tokens (RS256) carrying the user's roles and display name.
- Persistent RSA signing key loaded from a PEM file or the environment, with key rotation: the previous key stays
  published in the JWKS endpoint (`/oauth2/jwks`) while new tokens use the new one.

**Accounts and sign-in security**

- Self-service registration, account profile and password change through a JSON API.
- Optional multi-factor authentication (MFA) with TOTP authenticator apps (RFC 6238) and single-use recovery codes,
  for the hosted login, the password grant and social login. Authenticator secrets are encrypted at rest
  (AES-256-GCM).
- Social login with Google, Facebook and GitHub through Spring Security OAuth2 Client (opt-in).
- Email verification ([#93](https://github.com/pulbhaba/eXplosion/issues/93)): `POST /user/me/email-verification`
  sends a single-use, expiring link and `POST /public/email-verification` uses it; changing the address clears the
  flag, and userinfo's `email_verified` is the stored value. See
  [Email verification](docs/07_Security_Considerations_v1.md#email-verification).
- Social account linking policy ([#93](https://github.com/pulbhaba/eXplosion/issues/93)):
  `app.auth.social.linking-policy` (`never`, `verified-email` by default, or `verified-provider-email`) decides when
  a social identity may link to an existing account, and only provider-verified addresses count (Google by default;
  others with `app.auth.social-login.providers.<id>.trust-email-verified`). See
  [Account linking policy](docs/11_Social_Login_v1.md#account-linking-policy).
- Password hashing with Argon2id by default ([#90](https://github.com/pulbhaba/eXplosion/issues/90)): the algorithm
  and its parameters are configurable, and hashes made with bcrypt are upgraded on the user's next sign-in.
- Password policy, account lockout after repeated failed sign-ins, and per-IP rate limiting of registration,
  password reset and login, with trusted reverse-proxy handling of `X-Forwarded-For`.
- Password reset with hosted pages and pluggable notification providers: SMTP, SendGrid and Amazon SES for email,
  Amazon SNS for SMS, and a logging provider for development.

**Administration and operations**

- CORS origin allowlist ([#88](https://github.com/pulbhaba/eXplosion/issues/88)), empty by default, applied to the
  API and the OAuth 2 endpoints.
- Health probes (liveness and readiness) and authentication metrics, with Prometheus export
  ([#92](https://github.com/pulbhaba/eXplosion/issues/92)).
- Role-based access control with an admin user management API: list and search users, grant and revoke roles,
  enable or disable accounts, reset a user's MFA.
- Configurable roles ([#94](https://github.com/pulbhaba/eXplosion/issues/94)): `app.auth.roles` defines them. Without
  a profile only `ROLE_ADMIN` and `ROLE_USER` exist; the `albedo` profile adds `ROLE_EDITOR` and others.
- Role requests: a user requests a role that is marked requestable (`ROLE_EDITOR` under the `albedo` profile) and an
  administrator approves or rejects it.
- Login sessions in the database ([#91](https://github.com/pulbhaba/eXplosion/issues/91)), so they survive restarts
  and are shared by replicas: the `SESSION` cookie, set with `APP_AUTH_SESSION_*`. See
  [Login sessions](docs/14_Operations_v1.md#login-sessions).
- Production startup check ([#89](https://github.com/pulbhaba/eXplosion/issues/89)): with the `prod` profile the
  service refuses to start while a development fallback is in place. See
  [Production-required settings](docs/15_Configuration_and_Deployment_Reference_v1.md#production-required-settings).
- Consumer migrations and a consumer guide ([#95](https://github.com/pulbhaba/eXplosion/issues/95)): other projects
  pin a release, add a profile overlay and their own `V1000+` Flyway migrations. See the
  [consumer guide](docs/18_Consumer_Guide_v1.md).
- `local-user` command in the same JAR to bootstrap the first admin and manage accounts without starting the web
  server.
- Versioned database migrations with Flyway, and audit history of account changes with Hibernate Envers.
- Security scanning in CI: CodeQL, Trivy container image scanning and gitleaks secret scanning.

## Roadmap

Planned work is tracked as [open issues](https://github.com/pulbhaba/eXplosion/issues).

## Quick start

### Docker Compose

This Compose file builds eXplosion from source, starts MySQL next to it, and registers one demo client for the
client credentials grant. Save it as `compose.yaml` in the repository root:

```yaml
services:
  mysql:
    image: mysql:8.0
    environment:
      MYSQL_DATABASE: auth
      MYSQL_ROOT_PASSWORD: change-me
    healthcheck:
      test: ["CMD", "mysqladmin", "ping", "-h", "localhost", "-pchange-me"]
      interval: 5s
      retries: 20
    volumes:
      - mysql-data:/var/lib/mysql

  explosion:
    build:
      context: .
      dockerfile: auth-api/Dockerfile
    depends_on:
      mysql:
        condition: service_healthy
    ports:
      - "8080:8080"
    environment:
      SPRING_PROFILES_ACTIVE: dev
      SPRING_DATASOURCE_URL: jdbc:mysql://mysql:3306/auth
      SPRING_DATASOURCE_USERNAME: root
      SPRING_DATASOURCE_PASSWORD: change-me
      APP_AUTH_ISSUER: http://localhost:8080
      APP_AUTH_CLIENTS_0_CLIENT_ID: demo-service
      APP_AUTH_CLIENTS_0_SECRET: demo-secret
      APP_AUTH_CLIENTS_0_GRANT_TYPES: client_credentials
      APP_AUTH_CLIENTS_0_SCOPES: read
    volumes:
      - explosion-data:/app/data

volumes:
  mysql-data:
  explosion-data:
```

Start it and request a token:

```sh
docker compose up --build -d
curl -s http://localhost:8080/oauth2/jwks
curl -s -u demo-service:demo-secret -d grant_type=client_credentials -d scope=read \
  http://localhost:8080/oauth2/token
```

Flyway creates the schema on the first start. The `dev` profile generates a JWT signing key and keeps it in the
`explosion-data` volume, and uses a built-in development MFA key: both are for local use only. See
[Secrets and production](#secrets-and-production) before deploying.

### Gradle

Requirements: JDK 17 where Gradle can find it (the toolchain does not download one) and a MySQL 8 database named
`auth` on `localhost:3306`. The `dev` profile connects as `root` with password `test_pass`; override it with
`SPRING_DATASOURCE_USERNAME` and `SPRING_DATASOURCE_PASSWORD`.

```sh
./gradlew clean build
SPRING_PROFILES_ACTIVE=dev ./gradlew :auth-api:bootRun
```

The server listens on `http://localhost:8080`. Without client configuration no OAuth client is registered; add one
as shown in [Configuration](#configuration).

### Create the first admin

The executable JAR includes a `local-user` command that works against the same database without starting the web
server. The password is read from standard input or a hidden prompt, never from the command line:

```sh
./gradlew :auth-api:bootJar
java -jar auth-api/build/libs/auth-api.jar local-user add --username admin --role ROLE_ADMIN
```

In the Compose stack, run the same command inside the container:

```sh
docker compose exec explosion java -jar /app/app.jar local-user add --username admin --role ROLE_ADMIN
```

See [Local user administration](docs/16_API_and_Administration_Reference_v1.md#local-user-administration) for
`--password-stdin`, the other subcommands and exit codes.

## Configuration

eXplosion is configured with Spring Boot properties in `auth-api/src/main/resources/application.properties`, which
every property can override with an environment variable (for example `app.auth.issuer` as `APP_AUTH_ISSUER`). The
full list of properties is in the
[configuration reference](docs/15_Configuration_and_Deployment_Reference_v1.md#configuration).

### OAuth clients

Clients are a list under `app.auth.clients[<i>].*`. Nothing is registered by default.

```properties
app.auth.clients[0].client-id=web
app.auth.clients[0].type=confidential
app.auth.clients[0].secret=${WEB_CLIENT_SECRET}
app.auth.clients[0].grant-types=authorization_code,refresh_token
app.auth.clients[0].redirect-uris=https://app.example.com/callback
app.auth.clients[0].scopes=read,write
app.auth.clients[0].audiences=api.example.com

app.auth.clients[1].client-id=spa
app.auth.clients[1].type=public
app.auth.clients[1].grant-types=authorization_code,refresh_token
app.auth.clients[1].redirect-uris=https://app.example.com/oauth2redirect
app.auth.clients[1].scopes=read
```

Public clients have no secret, must use PKCE and rotate refresh tokens. Confidential clients authenticate with
`client_secret_basic` or `client_secret_post`; their secret is stored hashed. Each client can set its own
`audiences`, `access-token-ttl` and `refresh-token-ttl`; the defaults are `app.auth.access-token-ttl` (`PT1H`) and
`app.auth.refresh-token-ttl` (`PT12H`). `post-logout-redirect-uris` lists the URLs that OpenID Connect end-session
(`/connect/logout`) may redirect to. See [OAuth clients](docs/15_Configuration_and_Deployment_Reference_v1.md#oauth-clients)
for every key.

### CORS

Browsers may call eXplosion from another origin only if it is in the allowlist
`APP_AUTH_CORS_ALLOWED_ORIGINS` (`app.auth.cors.allowed-origins`, comma separated). It is empty by default, so no
other origin is allowed, and a wildcard is refused under the `prod` profile. The policy covers the API, the OAuth 2
endpoints and preflight requests. See
[Cross-origin requests](docs/07_Security_Considerations_v1.md#cross-origin-requests-cors).

### Password hashing

New passwords and client secrets are hashed with Argon2id. Algorithm and parameters are set with
`app.auth.password-hashing.*` (environment variables `APP_AUTH_PASSWORD_HASHING_*`). Existing bcrypt hashes keep
working and are upgraded to the configured algorithm on the user's next successful sign-in. See
[Password storage](docs/07_Security_Considerations_v1.md#password-storage).

### Email verification and social linking

`app.auth.email-verification.*` sets the link lifetime (`token-ttl`, default `PT24H`), the resend interval and the
page the link opens (`link-base-url`); `app.auth.social.linking-policy` (env: `APP_AUTH_SOCIAL_LINKING_POLICY`,
default `verified-email`) sets when social identities link to existing accounts. See
[Email verification](docs/07_Security_Considerations_v1.md#email-verification) and
[Account linking policy](docs/11_Social_Login_v1.md#account-linking-policy).

### Health and metrics

`/actuator/health`, `/actuator/health/liveness` and `/actuator/health/readiness` are anonymous and return the status
only. `/actuator/metrics` and `/actuator/prometheus` need `ROLE_ADMIN`. Nothing else is exposed. See
[Operations](docs/14_Operations_v1.md).

### Profiles

- `dev`: local development. Generates a JWT signing key if none is configured and falls back to development
  secrets.
- `prod`: production. Never generates a signing key.
- `social`: social login provider settings (`application-social.properties`); see
  [Social login](docs/11_Social_Login_v1.md).
- `albedo`: an example of a consumer profile that is not part of the jar. It comes from the
  [albedo-auth](https://github.com/pulbhaba/albedo-auth) overlay, which pins an eXplosion release and places `config/application-albedo.properties`,
  `config/application-dev.properties` and `config/albedo-banner.txt` next to it. [Albedo](https://github.com/pulbhaba/albedo-infrastructure), a novel
  reading platform, runs eXplosion with `SPRING_PROFILES_ACTIVE=prod,albedo`; the profile registers Albedo's web,
  mobile and CLI clients and sets its MFA issuer name, email subject and banner. A project of your own can follow the
  same pattern with its own profile; see the [consumer guide](docs/18_Consumer_Guide_v1.md). See
  [Albedo profile](docs/15_Configuration_and_Deployment_Reference_v1.md#albedo-profile).

### Secrets and production

Keep these out of version control and pass them from the environment or a secrets manager:

| Setting | Purpose |
|---------|---------|
| `AUTH_JWT_RSA_PRIVATE_KEY_FILE` or `AUTH_JWT_RSA_PRIVATE_KEY` | RSA private key (PKCS#8 PEM, 2048 bits or more) that signs access tokens. Required outside `dev`. |
| `AUTH_JWT_PREVIOUS_RSA_KEY_FILE` | The previous key during a key rotation. |
| `APP_AUTH_MFA_ENCRYPTION_KEY` | Base64 of 32 random bytes; encrypts the TOTP secrets. Required outside `dev` and `test`. |
| `SPRING_DATASOURCE_URL`, `SPRING_DATASOURCE_USERNAME`, `SPRING_DATASOURCE_PASSWORD` | Database connection. |
| `APP_AUTH_CLIENTS_<i>_SECRET` | Confidential client secrets. |
| `APP_AUTH_ISSUER` | Public URL of the server, used as the token issuer. |

Under the `prod` profile the service refuses to start while any of these is still a development fallback; see
[Production-required settings](docs/15_Configuration_and_Deployment_Reference_v1.md#production-required-settings).
Behind a reverse proxy, set `APP_AUTH_TRUSTED_PROXIES` so client IPs for rate limiting are read from
`X-Forwarded-For`. Deployment details, account lockout, rate limiting, notification providers and the password
policy are described in the [configuration and deployment reference](docs/15_Configuration_and_Deployment_Reference_v1.md).

## API overview

- `/oauth2/authorize`, `/oauth2/token`, `/oauth2/revoke`, `/oauth2/jwks`: standard authorization server endpoints.
- `/.well-known/openid-configuration`, `/userinfo`, `/connect/logout`: OpenID Connect discovery, userinfo and
  end-session.
- `/actuator/health`, `/actuator/health/liveness`, `/actuator/health/readiness`: health probes (anonymous, status
  only).
- `/login`, `/login/mfa`: hosted sign-in pages.
- `/public/**`: registration and password reset, without authentication.
- `/user/**`: the signed-in user's account, password, MFA and role requests (bearer token).
- `/admin/**`: user management and role-request approval (bearer token with `ROLE_ADMIN`).

Every endpoint, its errors and example `curl` requests are in the
[API and administration reference](docs/16_API_and_Administration_Reference_v1.md). `api.http` has ready-to-run
requests for the IntelliJ HTTP client.

## Project structure

- `auth-api/`: Spring Boot application with the REST endpoints and the OAuth2 authorization server
- `auth-data/`: JPA entities and Spring Data repositories
- `auth-client/`: DTOs, exceptions and utilities shared with clients and other modules
- `docs/`: detailed documentation
- `api.http`: example HTTP requests

## Documentation

- [Introduction](docs/01_Introduction_v1.md)
- [System architecture](docs/02_System_Architecture_v1.md): components, filter chains, token flows and data stores
- [User registration](docs/03_User_Registration_v1.md) and the username policy
- [Roles and permissions](docs/04_Roles_and_Permissions_v1.md)
- [JWT token generation](docs/05_JWT_Token_Generation_v1.md) and signing key rotation
- [Password reset](docs/06_Password_Reset_v1.md)
- [Security considerations](docs/07_Security_Considerations_v1.md)
- [Implementation details](docs/08_Implementation_Details_v1.md)
- [Testing](docs/09_Testing_v1.md)
- [Deployment](docs/10_Deployment_v1.md)
- [Social login](docs/11_Social_Login_v1.md)
- [Security scanning](docs/12_Security_Scanning_v1.md): CI scans, gate policy and false positives
- [Database migrations](docs/13_Database_Migrations_v1.md): Flyway, baselining existing databases and adding a
  migration
- [Operations](docs/14_Operations_v1.md): health probes, metrics and monitoring
- [Configuration and deployment reference](docs/15_Configuration_and_Deployment_Reference_v1.md): every property,
  OAuth clients, profiles, Docker Compose, CI and compatibility notes
- [API and administration reference](docs/16_API_and_Administration_Reference_v1.md): security model, endpoints,
  example requests, roles and the `local-user` command
- [OpenID Connect](docs/17_OpenID_Connect_v1.md): discovery, ID tokens, userinfo and end-session
- [Consumer guide](docs/18_Consumer_Guide_v1.md): pinning a release, a profile overlay, consumer migrations and
  upgrades

## Releases

Each semver tag (for example `v0.6.0`) has a [GitHub Release](https://github.com/pulbhaba/eXplosion/releases) with
the executable JAR, `explosion-<tag>.jar`, and its SHA-256 checksum, `explosion-<tag>.jar.sha256`. Releases up to
`v0.6.0` were published under the earlier name as `albedo-auth-<tag>.jar`. Run a release with
`java -jar explosion-<tag>.jar` and the configuration above.

## Security

Please do not report vulnerabilities in public issues. Contact the maintainer privately through the
[GitHub profile](https://github.com/pulbhaba) instead. The security model is described in
[Security considerations](docs/07_Security_Considerations_v1.md) and the
[API reference](docs/16_API_and_Administration_Reference_v1.md#security-overview).

## Contributing

Issues and pull requests are welcome. Before opening a pull request, run `./gradlew clean build`, which runs the
tests, Spotless (google-java-format) and Checkstyle; `./gradlew spotlessApply` fixes formatting. Use conventional
commit messages (`feat: ...`, `fix: ...`, `docs: ...`) and reference the issue.

## License

eXplosion is licensed under the [Apache License 2.0](LICENSE).

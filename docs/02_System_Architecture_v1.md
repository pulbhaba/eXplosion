# eXplosion Service Architecture

## High-Level Architecture Diagram

The auth service owns accounts, roles, role (promotion) requests, and token issuance for Albedo. It is a single
Spring Boot application (`auth-api`) backed by MySQL. Other Albedo services never call it to check a token: they
verify its RS256-signed JWT access tokens locally against the public keys it publishes at `/oauth2/jwks`.

```mermaid
flowchart LR
    subgraph clients["Clients"]
        web["Web frontend<br/>(browser, calls /api/...)"]
        mobile["Mobile apps<br/>(public client albedo-mobile)"]
        cli["Command-line tool<br/>(public client albedo-cli)"]
        svc["Machine clients<br/>(client_credentials)"]
    end

    proxy["Frontend /api proxy<br/>strips the /api prefix"]

    subgraph auth["Auth service: auth-api"]
        chains["Security filter chains<br/>authorization server, bearer API, form login"]
        controllers["Controllers<br/>/public, /user, /admin"]
        services["Services<br/>accounts, passwords, role requests, logout"]
        keys["JWT signing keys<br/>RSA, served at /oauth2/jwks"]
    end

    mysql[("MySQL<br/>accounts, roles, OAuth2 store")]
    notify["Password-reset notifications<br/>log, SMTP, SES, SendGrid, SNS"]
    social["Social login providers<br/>(optional, off by default)"]
    novels["Novels service<br/>verifies tokens via JWKS"]

    web --> proxy
    proxy -->|"/oauth2, /public, /user, /admin"| chains
    proxy -->|"novels paths, Bearer token"| novels
    mobile -->|"authorize + token"| chains
    mobile -->|"Bearer token"| novels
    cli -->|"authorize + token"| chains
    cli -->|"Bearer token"| novels
    svc -->|"token"| chains
    chains --> controllers --> services
    chains --> keys
    services --> mysql
    chains --> mysql
    services -.-> notify
    chains -.-> social
    novels -.->|"GET /oauth2/jwks"| keys
```

### Modules

The Gradle build has three modules. Only `auth-api` is a runnable application.

```mermaid
flowchart TD
    api["auth-api<br/>Spring Boot app: security config, controllers,<br/>services, token customisation, signing keys, CLI"]
    data["auth-data<br/>JPA entities and Spring Data repositories<br/>(Envers auditing)"]
    client["auth-client<br/>DTOs, Role enum, exceptions,<br/>field and password policies, PasswordTools"]

    api -->|"implementation"| data
    api -->|"implementation"| client
    data -->|"implementation"| client
```

### Security filter chains

Three Spring Security filter chains split the HTTP surface. The first chain whose matcher fits a request handles
it. `PublicEndpointRateLimitFilter` runs as a servlet filter in front of them and limits `POST /public/user/register`,
`POST /login`, and `GET /public/user/{username}/reset-password` with `POST /password-reset` per remote IP address
(`request.getRemoteAddr()`). Behind a reverse proxy, Tomcat's `RemoteIpValve` (`server.forward-headers-strategy=native`)
replaces that address with the right-most untrusted `X-Forwarded-For` entry, but only when the immediate peer
matches `server.tomcat.remoteip.internal-proxies` (env `APP_AUTH_TRUSTED_PROXIES`, default loopback only). From
any other peer the headers are ignored, so a client cannot choose its own window. The deployment must set
`APP_AUTH_TRUSTED_PROXIES` to the frontend proxy's address; until it does, callers through that proxy share one
window per endpoint.

```mermaid
flowchart TD
    req["Incoming request"] --> rl["PublicEndpointRateLimitFilter<br/>(servlet filter, in-memory windows)"]
    rl --> asChain{"Authorization server endpoint?<br/>/oauth2/token, /oauth2/authorize,<br/>/oauth2/jwks, /oauth2/revoke, ..."}
    asChain -->|yes| as["Chain 1: authorizationServerSecurityFilterChain<br/>password grant + public-client refresh added;<br/>browsers without a session go to /login"]
    asChain -->|no| apiMatch{"/user/** or /admin/**?"}
    apiMatch -->|yes| api["Chain 2: apiFilterChain<br/>stateless, Bearer JWT only, no CSRF;<br/>/admin/** needs ROLE_ADMIN,<br/>/user/** needs a user account (not an OAuth client)"]
    apiMatch -->|no| def["Chain 3: filterChain (default)<br/>/public/**, /login/**, /oauth2/** permitted;<br/>form login, HTTP Basic, optional social login;<br/>login sessions tracked in the session registry"]
```

All chains that accept bearer tokens use the same `JwtDecoder`: it verifies the signature against the service's own
JWK set, applies the default validators, and rejects a token whose `jti` is in `revoked_jwt_tokens`. The
`roles` claim is mapped to granted authorities alongside the scope authorities.

### Token issuance flows

Access tokens are RS256 JWTs signed with the current key. User tokens carry `sub` (username), `roles`, and `name`;
client-credentials tokens carry an empty `roles` list (`[]`) and no `name`. Clients are configured under
`app.auth.clients[<i>].*` and provisioned at startup: a missing client is created with its client id as
registration id, an existing one is updated in place when it differs from the configuration, and registrations
that are not configured are left alone. Without configuration no client is registered. The `albedo` profile
from the [albedo-auth](https://github.com/pulbhaba/albedo-auth) overlay (outside the jar) configures the Albedo clients from the `app.auth.*` settings below:

| Client | Type | Grants | Refresh tokens |
|--------|------|--------|----------------|
| `albedo-client` (`app.auth.client-id`) | Registered as confidential (`client_secret_basic` or `client_secret_post`), but see below | `password`, `refresh_token`, `authorization_code`, `client_credentials` | Reused |
| `albedo-mobile` (`app.auth.mobile.client-id`) | Public (no secret), PKCE required | `authorization_code`, `refresh_token` | Rotated on every use |
| `albedo-cli` (`app.auth.cli.client-id`) | Public (no secret), PKCE required, loopback redirect `http://127.0.0.1:<any port>/callback` | `authorization_code`, `refresh_token` | Rotated on every use |

The `albedo-client` secret is not confidential in practice: the web frontend runs the password grant from the
browser, so the secret ships in the browser bundle. Anyone can authenticate as `albedo-client`, including with the
`client_credentials` grant. Do not treat this secret, or a token issued to this client, as proof that a call comes
from a trusted backend.

**Password grant (web frontend).** The frontend posts its client credentials and the user's credentials to
`/api/oauth2/token`; the proxy forwards the call to `/oauth2/token`.

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser (frontend)
    participant P as /api proxy
    participant AS as Auth: token endpoint
    participant PP as OAuth2PasswordAuthenticationProvider
    participant DB as MySQL

    B->>P: POST /api/oauth2/token<br/>grant_type=password, client_id, client_secret, username, password
    P->>AS: POST /oauth2/token
    AS->>DB: Load registered client, check secret
    AS->>PP: Authenticate password grant
    PP->>DB: Load account (users, roles) and check password
    PP->>PP: Build JWT: sub, aud=client_id, scope, roles, name, jti<br/>sign RS256 with current key
    PP->>DB: Save authorization (oauth2_authorization) with refresh token
    PP-->>B: access_token + refresh_token
```

**Authorization code with PKCE (mobile apps).** The mobile client has no secret; it authenticates the code exchange
with the PKCE verifier and the later refresh and revocation calls with its `client_id` only.

```mermaid
sequenceDiagram
    autonumber
    participant M as Mobile app
    participant AS as Auth: authorization server
    participant L as Auth: /login (default chain)
    participant DB as MySQL

    M->>AS: GET /oauth2/authorize<br/>client_id=albedo-mobile, code_challenge (S256), redirect_uri
    AS-->>M: No login session: redirect to /login
    M->>L: POST /login (username, password)
    L->>DB: Check credentials, register login session
    L-->>M: Redirect back to /oauth2/authorize
    M->>AS: GET /oauth2/authorize (again, with the login session cookie)
    Note over AS: AuthorizePromptFilter: prompt=login or max_age=0 ends the<br/>session and shows /login, resuming the request without prompt
    Note over AS: ExpiredLoginSessionFilter: a session expired by a<br/>password change is logged out and sent back to /login
    AS->>DB: Save authorization with code and code_challenge
    AS-->>M: Redirect to org.akbo.albedo.novels:/oauth2redirect?code=...
    M->>AS: POST /oauth2/token<br/>grant_type=authorization_code, code, code_verifier, client_id
    AS->>AS: Check code_verifier against the stored code_challenge,<br/>refuse with invalid_grant on mismatch
    AS->>DB: Reload account: refuse if missing, disabled, locked, or expired
    AS->>AS: Token customizer adds roles and name<br/>sign RS256
    AS->>DB: Update authorization with tokens
    AS-->>M: access_token + refresh_token
```

**Refresh and client credentials.** The refresh check applies to every refresh token, including those from the
password grant, so a disabled or locked account stops receiving tokens at its next refresh.

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant AS as Auth: token endpoint
    participant DB as MySQL

    rect rgba(128, 128, 128, 0.1)
    Note over C,DB: Refresh (web client with secret, mobile client with client_id only)
    C->>AS: POST /oauth2/token<br/>grant_type=refresh_token, refresh_token
    AS->>DB: Find authorization by refresh token
    AS->>DB: Reload account: current roles and display name
    alt Account deleted, disabled, locked, or account or credentials expired
        AS-->>C: 400 invalid_grant (no new tokens)
    else Account usable
        AS->>AS: New access token with fresh roles and name
    Note over AS: Mobile: a new refresh token replaces the old one
    AS->>DB: Update authorization
        AS-->>C: access_token (+ refresh_token)
    end
    end

    rect rgba(128, 128, 128, 0.1)
    Note over C,DB: Client credentials (albedo-client only)
    C->>AS: POST /oauth2/token<br/>grant_type=client_credentials, client secret
    AS->>DB: Load registered client, check secret
    AS->>AS: JWT with sub=client_id, roles=[], no name
    AS-->>C: access_token
    end
```

A client-credentials token is not a user account: `apiFilterChain` refuses it on `/user/**` because its subject is a
registered client, and `/admin/**` never accepts it because its `roles` claim is always empty.

### Where `roles` and `name` come from

- **`roles`**: the account's rows in `user_roles` (joined to `roles`), sorted. The password grant reads them from the
  account it has just authenticated; the authorization-code and refresh-token grants reload the account in
  `rolesClaimCustomizer`, so a role change takes effect on the next refresh. Roles are independent: `ROLE_USER`
  (reader), `ROLE_EDITOR` (writer), and `ROLE_ADMIN` (administration only) do not imply one another. See
  [Roles and Permissions](04_Roles_and_Permissions_v1.md).
- **`name`**: the account's display name when it has one, otherwise its username (`AccountNameClaim`).

### Signing keys and JWKS

`JwtSigningKeyLoader` resolves the RSA key at startup:

```mermaid
flowchart TD
    start["Startup"] --> both{"Inline key and key file both set?"}
    both -->|yes| fail1["Fail startup"]
    both -->|no| inline{"AUTH_JWT_RSA_PRIVATE_KEY set?"}
    inline -->|yes| useInline["Use inline PKCS#8 key"]
    inline -->|no| file{"AUTH_JWT_RSA_PRIVATE_KEY_FILE set?"}
    file -->|yes| useFile["Read key from file"]
    file -->|no| gen{"generate-if-missing<br/>and not prod profile?"}
    gen -->|no| fail2["Fail startup"]
    gen -->|yes| local["Load generated-key-file,<br/>or generate and save it once"]
    useInline --> prev
    useFile --> prev
    local --> prev
    prev["Optional previous key<br/>(AUTH_JWT_PREVIOUS_RSA_KEY or _FILE)"] --> out["Current key signs tokens;<br/>/oauth2/jwks and the decoder<br/>accept current and previous keys"]
```

The `dev` profile enables `generate-if-missing`; the `prod` profile never honours it. Key material is never logged.
See [JWT Token Generation](05_JWT_Token_Generation_v1.md) for the token and JWKS endpoints.

### Data stores

```mermaid
flowchart LR
    subgraph mysql["MySQL database"]
        subgraph jpa["JPA entities (auth-data, schema by Flyway migrations)"]
            users["users"]
            roles["roles"]
            userRoles["user_roles"]
            pcr["password_change_request"]
            rur["role_update_requests"]
            revoked["revoked_jwt_tokens"]
            audit["Envers audit tables"]
        end
        subgraph sas["Spring Authorization Server (JDBC, schema by Flyway migrations)"]
            regClient["oauth2_registered_client"]
            authz["oauth2_authorization"]
            consent["oauth2_authorization_consent"]
        end
        subgraph springSession["Spring Session (JDBC, schema by Flyway migrations)"]
            sessions["SPRING_SESSION, SPRING_SESSION_ATTRIBUTES<br/>(hosted-login sessions)"]
        end
    end
    subgraph memory["In memory, per instance"]
        rate["Rate-limit windows"]
    end
    users --- userRoles --- roles
```

| Store | Holds | Notes |
|-------|-------|-------|
| `users`, `roles`, `user_roles` | Accounts, display names, enabled flag, failed-login count and lockout, role assignments | `User`, `UserRole` entities |
| `password_change_request` | Pending password-reset requests | Created by `/public/user/{username}/reset-password` |
| `role_update_requests` | `ROLE_EDITOR` requests and their review status | Reviewed under `/admin/promotions` |
| `revoked_jwt_tokens` | `jti` and expiry of access tokens revoked by `POST /user/logout` | Expired rows are pruned on the next logout |
| `oauth2_authorization` | Issued codes, access and refresh tokens per authorization | Logout removes the refresh token's authorization; `PUT /user/me/password` and a reset through `POST /public/change-password/` delete all of the account's authorizations in the transaction that saves the password |
| `oauth2_registered_client` | The configured clients (`albedo-client`, `albedo-mobile` and `albedo-cli` with the `albedo` profile) | Created or updated from `app.auth.clients` at startup |
| `SPRING_SESSION`, `SPRING_SESSION_ATTRIBUTES` | Hosted-login HTTP sessions (form, MFA step and social login), indexed by account | Shared by all replicas (see `14_Operations_v1.md`, "Login sessions"). `PUT /user/me/password` and a reset through `POST /public/change-password/` expire them, so a stale session cannot authorise a new code |

### How other Albedo services use auth

- **Frontend (web):** the browser sends every API call under `/api/...`. The frontend's proxy strips the prefix and
  forwards `oauth2`, `public`, `user`, and `admin` paths to auth and the novels paths to the novels service. The
  frontend signs in with the password grant, refreshes with the refresh-token grant, and logs out through
  `POST /user/logout` and `/oauth2/revoke`.
- **Mobile apps:** sign in through the hosted login page with the authorization-code flow and PKCE as the public
  `albedo-mobile` client. Their tokens carry `aud=albedo-mobile` (`aud` is the client's configured `audiences`,
  which the `albedo` profile sets to each client's own id). `POST /user/logout` revokes the app's tokens but cannot end the browser's login session, so after a
  sign-out the apps send `prompt=login` on the next authorization request to show the login form again (see the
  README's "Authorization request parameters").
- **Command-line tool (`albedo-cli`):** signs in like the mobile apps, through the hosted login page with the
  authorization-code flow and PKCE as the public `albedo-cli` client, receiving the code on a loopback redirect
  (`http://127.0.0.1:<port>/callback`, any port). Its tokens carry `aud=albedo-cli`.
- **Novels service:** a resource server. It fetches the signing keys from `AUTH_JWKS_URL` (auth's `/oauth2/jwks`),
  verifies the token signature (RS256), issuer (`AUTH_ISSUER`), and audience (`AUTH_AUDIENCES`), requires `exp`,
  `iss`, `aud`, `sub`, and `roles`, and authorises reader and writer actions from `ROLE_USER` and `ROLE_EDITOR`.
  Novels does not check auth's revocation list, so a revoked access token stays usable there until it expires.
  `AUTH_AUDIENCES` is a comma-separated list; every client whose tokens call novels must be in it. The
  infrastructure configuration sets `albedo-client,albedo-mobile,albedo-cli` (pulbhaba/albedo-infrastructure#48);
  a deployment that leaves out `albedo-cli` rejects command-line tool tokens with 401.

## Technology Stack

The eXplosion service utilizes the following technologies:

- **Java 17**: Core programming language.
- **Spring Boot 4.2.x**: Primary framework.
- **Spring Security & Spring Authorization Server**: For authentication and OAuth2/OIDC.
- **MySQL 8.x**: Relational database for persistence.
- **Hibernate / JPA**: Object-Relational Mapping.
- **Gradle**: Build and dependency management.
- **Lombok**: To reduce boilerplate code.
- **ModelMapper**: For DTO-to-Entity mapping.

## Project Structure

The eXplosion service is organized as a multi-module Gradle project:

1. **`auth-client`**
    - Shared module containing DTOs (`UserDto`, `PasswordChangeDto`), custom exceptions, and common utilities (`PasswordTools`).
    - Intended to be used as a dependency by other services that need to interact with eXplosion.

2. **`auth-data`**
    - Data access layer containing JPA entities (`User`, `UserRole`, `PasswordChangeRequest`) and Spring Data repositories.
    - Handles persistence logic and database schema management.

3. **`auth-api`**
    - Core service implementation exposing REST endpoints.
    - Configures Spring Security and the OAuth2 Authorization Server.
    - Implements business logic for user registration, password management, and notifications.

## Key Service Flows

### 1. User Authentication (Resource Owner Password Credentials)
- Client sends user credentials to `/oauth2/token`.
- `auth-api` validates credentials against `auth-data`.
- On success, `auth-api` generates and signs a JWT access token.

### 2. User Registration
- Client sends registration details to `/public/user/register`.
- `auth-api` hashes the password and saves a new `User` entity via `auth-data`.
- Default roles are assigned to the new user.

### 3. Password Reset
- User requests a reset on the hosted page `/password-reset`, or a client does via
  `/public/user/{username}/reset-password`.
- `auth-api` generates a secure token and saves a `PasswordChangeRequest`.
- A notification is sent via the active provider (e.g., Email, SMS, or Log).
- User completes the reset by providing a new password and the token, on the hosted page `/password-reset/{key}` or
  through `/public/change-password/`. The token works
  once and only within `app.auth.password-reset-token-ttl`; the reset expires the account's other open tokens,
  deletes all its stored authorizations (refresh tokens stop working) and expires its login sessions, exactly like
  `PUT /user/me/password`. Access tokens already issued stay valid until they expire.

## Controllers & Endpoints

The authenticated API surface is intentionally small and composed of:

1. **UserController (`/user`)**
    - `GET /user/{username}` – Retrieve an account record (the account itself or `ROLE_ADMIN`).
    - `GET /user/me`, `PATCH /user/me` – Read and update the caller's own profile, including the display name.
    - `PUT /user/me/password` – Change the caller's password and revoke its refresh tokens.
    - `POST /user/role-requests`, `GET /user/role-requests/me` – Request `ROLE_EDITOR` and list own requests.
    - `POST /user/logout` – Revoke the caller's tokens.

   **AdminPromotionController (`/admin/promotions`)** – `ROLE_ADMIN` only.
    - `GET /admin/promotions`, `POST /admin/promotions/{id}/approve|reject` – Review role requests.

   Roles are independent permissions; see `04_Roles_and_Permissions_v1.md`.

2. **PublicController (`/public`)**
    - `POST /public/user/register` – Self-service registration.
    - `GET /public/user/{username}/reset-password` – Initiate password reset (sends the encrypted token via email).
    - `POST /public/change-password/` – Finalise password change with the encrypted token.

3. **OAuth 2.0 Token Endpoint (`/oauth2/token`)**
    - Provided by Spring Authorization Server; supports `password`, `client_credentials`,
      `refresh_token`, and `authorization_code` grant types for issuing JWT access tokens.
    - Client authentication uses HTTP Basic or `client_id`/`client_secret` request parameters.

# eXplosion Service - Build and Usage Instructions

## Instructions for Use

1. **Clone the Repository**: Clone the repository to your local machine.
    ```bash
    git clone <repository-url>
    cd eXplosion
    ```

2. **Build the Project**: Use Gradle to build the project.
    ```bash
    ./gradlew build
    ```

3. **Run the Service**: Start the service using Gradle. For Albedo, use the [albedo-auth](https://github.com/pulbhaba/albedo-auth) overlay, which pins an eXplosion release and adds the `albedo` profile.
    ```bash
    ./gradlew :auth-api:bootRun
    ```

4. **Access the Endpoints**: Use a tool like Postman or cURL to interact with the API endpoints provided by the
   controllers.

## Additional Notes

- Ensure you have Java and Gradle installed on your machine.
- Refer to the high-level architecture diagram to understand the interaction between different components.

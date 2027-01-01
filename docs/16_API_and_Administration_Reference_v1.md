# 16. API and Administration Reference

This page lists the security model, the HTTP endpoints, example requests and the `local-user` administration command
of eXplosion. The [README](../README.md) has an overview.

## Security Overview

- `/admin/**` requires `ROLE_ADMIN`; `/user/**` requires any authenticated user account; `/public/**` is accessible
  without authentication. See `BasicAuthWebSecurityConfiguration`.
- `/admin/**` and `/user/**` accept bearer access tokens only. They are stateless and do not accept HTTP Basic
  credentials or the hosted-login session cookie, so a browser cannot be made to call them with ambient credentials
  (no CSRF exposure). Tokens issued to an OAuth client itself (`client_credentials`) are not accounts and are refused
  on `/user/**`; usernames equal to a registered client id cannot be registered.
- `GET /user/{username}` returns an account record only to that account or to a `ROLE_ADMIN`; other callers get
  `403`. Account records never include the password.
- OAuth2 Authorization Server is configured in `AuthorizationServerConfiguration`. Clients come from the
  `app.auth.clients` properties: on startup `ConfiguredClientProvisioner` creates each configured client when missing
  and updates it in place when its registration differs (see
  [OAuth clients](15_Configuration_and_Deployment_Reference_v1.md#oauth-clients)).
- Two-step sign-in (TOTP, RFC 6238) is optional per account. For an account that has it, every password sign-in
  asks for a code: the password grant needs `mfa_code`, the hosted `/login` form continues to `/login/mfa`, and a
  social login linked to the account also stops at `/login/mfa`. HTTP Basic credentials of such an account are
  refused (`401`). A recovery code can stand in for an authenticator code once.
- Wrong codes count toward the account lockout like wrong passwords, and `POST /login/mfa` is rate limited per client
  IP. A code is accepted only once (replay protection). Enabling MFA revokes the account's refresh tokens and login
  sessions. Details are in [`07_Security_Considerations_v1.md`](07_Security_Considerations_v1.md).
- CORS allows only the origins in `APP_AUTH_CORS_ALLOWED_ORIGINS` (empty by default: no other origin); a wildcard is
  refused under `prod`. See [`07_Security_Considerations_v1.md`](07_Security_Considerations_v1.md#cross-origin-requests-cors).

## REST Endpoints (selected)

Public (no auth):

- `POST /public/change-password/` — Change password given a `PasswordChangeDto`
- `GET /public/user/{username}/reset-password` — Initiate a password reset (sends notification)
- `GET /password-reset`, `GET /password-reset/{key}` — The hosted pages of a password reset
- `POST /public/user/register` — Register a new user with `UserDto` (`emailAddress` required; `409` if the username
  or email address is taken)
- `POST /public/email-verification` — Use an email verification link: `{"token": "<token from the link>"}`; `200`
  marks the account's address verified. `400` with a message for an unknown, used or expired link, or one sent to
  an address the account no longer has. Rate limited per client IP. See
  [Email verification](07_Security_Considerations_v1.md#email-verification)

User (any authenticated account):

- `GET /user/{username}` — Fetch an account record (`UserDto`); the account itself or `ROLE_ADMIN` only
- `GET /user/me` — The caller's own account (`AccountDto`, including `displayName` and the immutable `subject`)
- `PATCH /user/me` — Update `displayName`, `firstName`, `lastName` or `emailAddress` (`409` if the email is taken).
  A different `emailAddress` clears `emailVerified`
- `POST /user/me/email-verification` — Send a single-use verification link to the account's current address;
  `202`. `409` when the account has no address or it is already verified, `429` when the last link was sent less
  than `app.auth.email-verification.resend-interval` ago. `GET /user/me` and `AdminUserDto` show `emailVerified`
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
- `POST /user/role-requests` — Request a role configured as requestable (`ROLE_EDITOR` under the `albedo` profile)
- `GET /user/role-requests/me` — List the caller's own role requests
- `POST /user/logout` — Revoke the caller's tokens

Admin (`ROLE_ADMIN` only):

- `GET /admin/promotions` — List role requests, optionally filtered by `status`
- `POST /admin/promotions/{id}/approve` — Add the requested role to the requesting account
- `POST /admin/promotions/{id}/reject` — Reject the request; roles are unchanged
- `GET /admin/users` — List accounts; `query`, `role`, `enabled`, `page` and `size` parameters
- `GET /admin/users/{username}` — Fetch one account (`AdminUserDto`)
- `PUT /admin/users/{username}/roles/{role}` — Grant a configured, assignable role (`ROLE_USER`, `ROLE_ADMIN` and, under the `albedo` profile, `ROLE_EDITOR`)
- `DELETE /admin/users/{username}/roles/{role}` — Revoke a role
- `PUT /admin/users/{username}/enabled` — Enable or disable the account with `{"enabled": true|false}`
- `DELETE /admin/users/{username}/mfa` — Reset two-step sign-in for a user who lost the authenticator and the
  recovery codes: removes the secret, a pending setup and the recovery codes, revokes the account's refresh tokens
  and ends its login sessions; returns the updated `AdminUserDto` (`mfaEnabled: false`). `404` unknown account;
  `409` when the account has neither two-step sign-in nor a pending setup, or is the administrator's own (which goes
  through the self-service disable). The user then signs in with the password alone and can set it up again

`AdminUserDto` includes `mfaEnabled` (two-step sign-in on), `locked` (failed-login lockout in force) and `subject`
(the account's immutable opaque subject).

The last enabled `ROLE_ADMIN` account cannot be disabled or lose `ROLE_ADMIN` (`409`). Request and response details
are in [`04_Roles_and_Permissions_v1.md`](04_Roles_and_Permissions_v1.md).

Hosted login:

- `GET /login` and `POST /login` — Sign-in form (CSRF protected)
- `GET /` and `GET /login` with no application waiting — With `app.auth.application-sign-in-url` set, a redirect to
  the application's sign-in address. `/login` first checks, with one redirect to `/login?direct`, that the browser
  keeps the session cookie; a browser that does not gets a page that asks to allow cookies, so it is never
  redirected endlessly.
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

## Role model

The roles an installation defines, which of them can be requested and their descriptions come from configuration
(`app.auth.roles`, see the Roles section of the configuration reference). The core defines `ROLE_ADMIN` and
`ROLE_USER`; the description below is the Albedo deployment (`albedo` profile).

Roles are independent, non-overlapping permissions. No role implies another, so a person needs all three roles to
hold all three sets of rights.

- `ROLE_USER` — reader rights (enforced by the novels service); in auth, an ordinary account.
- `ROLE_EDITOR` — writer rights (enforced by the novels service).
- `ROLE_ADMIN` — administration only: user management and role-request approval. It does not include editor or
  reader rights.

Registration grants `ROLE_USER` only. An account becomes a writer when an admin approves its role request;
approval adds `ROLE_EDITOR` and keeps the account's other roles. Only `ROLE_EDITOR` can be requested. An admin can also
grant or revoke any of the three roles and enable or disable accounts under `/admin/users`. Details are in
[`04_Roles_and_Permissions_v1.md`](04_Roles_and_Permissions_v1.md).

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
[Username policy](03_User_Registration_v1.md#username-policy) for the details and for handling existing
non-compliant names.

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

- Password hashing: Argon2id by default (`app.auth.password-hashing.*`); older bcrypt hashes are upgraded on sign-in. See [`07_Security_Considerations_v1.md`](07_Security_Considerations_v1.md#password-storage).
- Model mapping via `org.modelmapper:modelmapper`
- ID encoding utilities via `org.sqids:sqids`
- Logging level defaults to INFO; tweak via `logging.level.*` in properties

## Testing

Run tests (if present):

```
./gradlew test
```

The suite runs on H2. `application-test.properties` activates the `albedo` profile, a test fixture in `src/test/resources` that mirrors the albedo-auth overlay, since most integration tests
use the Albedo clients; `ConfiguredClientsIntegrationTest` runs without it. `FlywayMigrationMySqlIntegrationTest` also starts a MySQL 8.0 container with Testcontainers to
test the migrations; it is skipped when no Docker daemon is available.

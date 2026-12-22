# 5. JWT Token Generation

eXplosion exposes the OAuth 2.0 token endpoint provided by Spring Authorization Server.  
Clients authenticate with their client credentials and, for user login, request tokens
using the Resource Owner Password flow implemented in the API.

## OAuth 2.0 Token Endpoint

- **URL:** `POST /oauth2/token`
- **Authentication:** HTTP Basic (or `client_id`/`client_secret` in the request body)
- **Content-Type:** `application/x-www-form-urlencoded`

### Supported Grant Types

- `password` – authenticates an existing user with username and password.
- `client_credentials` – service-to-service access (no end user).
- `refresh_token` – obtain a new access token using a previously issued refresh token.
- `authorization_code` – browser, mobile and CLI sign-in through the hosted login page; requires a redirect URI
  configured for the client, and PKCE for public clients. With the `openid` scope it also returns an ID token (see
  [OpenID Connect](17_OpenID_Connect_v1.md)).

### Password Grant Request

```
POST /oauth2/token
Authorization: Basic YWxiZWRvLWNsaWVudDphbGJlZG8tc2VjcmV0
Content-Type: application/x-www-form-urlencoded

grant_type=password&username=reader01&password=P%40ssw0rd123&scope=read%20write
```

Without `scope` the grant gets every scope registered for the client. The password grant never grants
`openid`, even when it is requested or registered, because it issues no ID token; the response `scope` lists
what was granted, and refresh tokens from the grant keep working.

### Successful Response

```json
{
  "access_token": "eyJraWQiOiI1Ym...snip...TQ",
  "token_type": "Bearer",
  "expires_in": 3600,
  "scope": "read write",
  "refresh_token": "eyJraWQiOiI5MD...snip...0Q"
}
```

- `access_token`: JWT signed with the server’s RSA key.
- `token_type`: Always `Bearer`.
- `expires_in`: Access token lifetime in seconds (default 3600 seconds).
- `scope`: Granted scopes; defaults to the client’s configured scopes when omitted.
- `refresh_token`: Present when the client is allowed to receive refresh tokens.

### Error Responses

The endpoint follows OAuth 2.0 error semantics, e.g.:

- `invalid_grant` (`400`): Wrong username or password, an unknown, locked or disabled account on the password grant
  (the same body as a wrong password, `{"error":"invalid_grant"}`, so a lock is not revealed), an expired or
  revoked refresh token, or a refresh for an account that was deleted, disabled, locked, or expired (account or
  credentials).
- `mfa_required` / `invalid_mfa_code` (`400`): Password grant of an account with two-step sign-in, without a code
  or with a wrong one.
- `invalid_client`: Missing or invalid client credentials.
- `invalid_scope`: Requested scope is not registered on the client.

## Token Structure

This section describes access tokens. ID tokens, issued by the `authorization_code` grant for `openid` requests,
are described in [OpenID Connect](17_OpenID_Connect_v1.md#id-token); their `aud` is always the client id.

JWT access tokens produced by the server contain:

- **Header:** `alg` (`RS256`), `typ` (`JWT`), `kid` (identifier of the active RSA key).
- **Payload Claims:** Standard claims (`iss`, `sub`, `aud`, `exp`, `iat`, `jti`) and granted scopes under `scope`.
  For a user account, `sub` follows the client's subject type and `preferred_username` carries the username (see
  [Subject](#subject)).
- **Signature:** RS256 signature from the configured RSA key (see [Signing key](#signing-key)). The `kid` is the
  key's RFC 7638 thumbprint, so it stays the same across restarts for as long as the key does.

The `roles` claim (for example `["ROLE_EDITOR", "ROLE_USER"]`) is read from the database each time an access
token is issued, including on the `refresh_token` grant. A role change such as an approved promotion therefore
appears in the next refreshed access token without a new login; access tokens issued earlier keep their roles
until they expire.

### `name` claim

Access tokens issued to a user account by the `password`, `authorization_code` and `refresh_token` grants carry a
`name` claim, a string: the account's display name (pen name) when one is set, otherwise its username. Resource
servers can show it as the account's public name, for example a novel's author, without calling the auth service.

- Like `roles`, `name` is read from the database each time an access token is issued, including on the
  `refresh_token` grant. A display name changed through `PATCH /user/me` appears in the next refreshed access token;
  tokens issued earlier keep the old value until they expire.
- `name` is for display only. Identify the account by `sub` (see [Subject](#subject)).
- Tokens from the `client_credentials` grant have no `name` claim.

Example payload of a user access token (password grant):

```json
{
  "iss": "http://localhost:8080",
  "sub": "reader01",
  "aud": ["albedo-client"],
  "iat": 1766225730,
  "exp": 1766229330,
  "jti": "1f0b6c1e-6d2f-4f53-9b1a-0c9f0d2a4b77",
  "scope": "read write",
  "client_id": "albedo-client",
  "roles": ["ROLE_EDITOR", "ROLE_USER"],
  "preferred_username": "reader01",
  "name": "Night Owl"
}
```

This is a token of `albedo-client`, whose subject type is `username`. The same token for a client with the default
`opaque` subject type carries `"sub": "3f8c1d2e-5b7a-4c19-9e0d-6a2b4c8d1f07"` instead.

### Subject

Every account has an immutable, opaque **subject**: a random (version 4) UUID assigned when the account is created
(registration, admin or CLI creation, first social login) and never changed or reused. Username, display name and
email address stay separate attributes. Each client's **subject type** decides what its tokens carry as `sub`:

| `subject-type` | `sub` of access tokens, ID tokens and userinfo |
| --- | --- |
| `opaque` (default) | The account's subject, for example `3f8c1d2e-5b7a-4c19-9e0d-6a2b4c8d1f07`. |
| `username` | The account's username, as every token carried before subjects existed. |

- Access and ID tokens of a user account always also carry `preferred_username`, the username, whatever the subject
  type. Userinfo returns it with the `profile` scope.
- One client uses one type for its access tokens, ID tokens and userinfo, so its ID token `sub` and userinfo `sub`
  are always equal. The `refresh_token` grant issues the same `sub` again.
- `client_credentials` tokens are unchanged: their `sub` is the client id and they carry no `preferred_username`.
- The subject is returned as `subject` by `GET /user/me` (`AccountDto`), `GET /user/{username}` (`UserDto`) and the
  admin account views (`AdminUserDto`).
- Stored authorizations keep the username as their principal name, so issued refresh tokens keep working when a
  client's subject type changes; the next token they produce carries the new type's `sub`.
- Set the type per client with `app.auth.clients[<i>].subject-type`. A client registration made before subject types
  existed and not provisioned from configuration since has no stored type and keeps the `username` subject.

**Why not the username.** Usernames are account attributes, not identifiers. No endpoint renames an account today,
but an operator can change a username in the database, and an account removed from the database frees its username
for a new account. A consumer keyed on a username `sub` would then attach the old account's data to whoever holds
the name. The opaque subject never changes and is never reused.

**This service's own API.** `/user/**`, `/admin/**`, `POST /user/logout` and the MFA endpoints accept tokens of both
types. A token whose `sub` differs from its `preferred_username` carries an opaque subject: the account is found by
that subject (never by the `preferred_username` claim) and acts under its current username; a subject that matches
no account answers `401`. Any other token (a `username` subject, a token issued before `preferred_username` existed,
or a `client_credentials` token) is resolved by its `sub` as before.

### Migration path for existing subjects

The `V5` database migration gives every existing account a subject (see
[Database migrations](13_Database_Migrations_v1.md#v5-account-subject)). Nothing else changes for existing tokens:

1. **Albedo.** The `albedo` profile sets `subject-type=username` on `albedo-client`, `albedo-mobile` and
   `albedo-cli`, so Albedo tokens keep the username as `sub` and only gain `preferred_username`. Albedo services and
   data keyed on the username keep working without change.
2. **Other deployments upgrading.** A configured client without `subject-type` gets `opaque`, so its tokens' `sub`
   changes from the username to the subject at the first token issued after the upgrade. To keep the old meaning,
   set `app.auth.clients[<i>].subject-type=username` on every client before upgrading, then migrate as below.
3. **Moving a client to `opaque`.**
   1. Update each consumer (resource server or relying party) to accept both forms: if `sub` equals
      `preferred_username` (or the token has no `preferred_username`), it is a username; otherwise it is a subject.
   2. Record the subject next to every stored username: read it from a new token of the account
      (`sub` of an `opaque` client, or `subject` from `GET /user/me` with any token), or let an administrator export
      it from `GET /admin/users`.
   3. Re-key consumer data from the username to the subject, keeping the username only as a display or lookup
      attribute.
   4. Switch the client to `subject-type=opaque` and restart. Access tokens already issued keep their username `sub`
      until they expire (at most the access-token TTL); refreshed and new tokens carry the subject.
   5. Once no token with a username `sub` can still be valid, consumers can drop the username fallback.
4. **Going back.** Setting `subject-type=username` again restores username subjects from the next issued token.

### Grant differences

Access tokens issued by the `refresh_token` and `authorization_code` grants carry `scope` as a JSON array and
omit `client_id`; password-grant tokens carry `scope` as a space-delimited string.

Tokens are issued by the configured issuer (`app.auth.issuer`, default `http://localhost:8080`).

## Lifetimes

- **Access Token TTL:** Configurable via `app.auth.access-token-ttl` (default 1 hour), or per client via
  `app.auth.clients[<i>].access-token-ttl`.
- **Refresh Token TTL:** Configurable via `app.auth.refresh-token-ttl` (default 12 hours), or per client via
  `app.auth.clients[<i>].refresh-token-ttl`.
- Confidential clients reuse refresh tokens (`reuseRefreshTokens=true`); public clients rotate them on every use.
- Changing the password through `PUT /user/me/password` deletes every stored authorization of the account, so all
  of its refresh tokens stop working at once, and expires its hosted-login sessions, so none of them can obtain a
  new authorization code. Access tokens are self-contained JWTs and stay valid until they expire.

## Client Configuration

Clients are configured as a list under `app.auth.clients[<i>].*` and provisioned at startup (created when missing,
updated when they differ from the configuration). None is configured by default; the `albedo` profile
from the [albedo-auth](https://github.com/pulbhaba/albedo-auth) overlay configures the three Albedo clients. See the README's
[OAuth clients](../README.md#oauth-clients) for every key.

```
app.auth.clients[0].client-id=web
app.auth.clients[0].type=confidential
app.auth.clients[0].secret=${WEB_CLIENT_SECRET}
app.auth.clients[0].grant-types=password,refresh_token
app.auth.clients[0].scopes=read,write
app.auth.clients[0].audiences=novels-api
```

- Secrets are stored hashed with the configured `PasswordEncoder`.
- Access tokens carry the client's `audiences` as `aud`; a client without `audiences` gets its own client id, the
  framework default, so each Albedo client's tokens carry `aud=<its client id>`.
- `access-token-ttl` and `refresh-token-ttl` per client override the global lifetimes above.
- `subject-type` (`opaque`, the default, or `username`) selects the tokens' `sub`; see [Subject](#subject). The
  `albedo` profile sets `username` on its three clients.

## Resource Server Validation

Protected resources in the eXplosion API (e.g., endpoints under `/user/**`) act as a Resource Server. They validate the JWT access token provided in the `Authorization` header.

- **Header:** `Authorization: Bearer <access_token>`
- **Validation:** The server uses its configured `JWKSource` to verify the JWT's signature and expiration. It accepts RS256 signatures from the current and, during a rotation, the previous key.

## JWKS Endpoint

The server exposes its public keys at the JWKS (JSON Web Key Set) endpoint, allowing external resource servers to validate tokens issued by eXplosion.

- **URL:** `GET /oauth2/jwks`
- **Response:** Standard JWK Set with the public part of the current signing key and, during a rotation, the
  previous key. Each key carries `kty: RSA`, `use: sig` and its thumbprint `kid`.

## Signing key

Tokens are signed with one RSA key (at least 2048 bits) that the service loads at startup. The key must outlive
restarts: resource servers such as the novels service verify tokens against `/oauth2/jwks`, so a new key invalidates
every access token issued before it.

### Generate a key

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out jwt-signing-key.pem
chmod 600 jwt-signing-key.pem
```

The service reads an unencrypted PKCS#8 PEM (`-----BEGIN PRIVATE KEY-----`), which is what `openssl genpkey`
writes. Convert an older PKCS#1 key (`BEGIN RSA PRIVATE KEY`) with
`openssl pkcs8 -topk8 -nocrypt -in old.pem -out jwt-signing-key.pem`. The public key and the `kid` are derived from
the private key. Keep the file out of version control and back it up with the other deployment secrets.

### Configuration

| Property | Environment variable | Default | Meaning |
| --- | --- | --- | --- |
| `app.auth.jwt.rsa-private-key-file` | `AUTH_JWT_RSA_PRIVATE_KEY_FILE` | empty | Path to the PEM file (preferred, e.g. a mounted secret). |
| `app.auth.jwt.rsa-private-key` | `AUTH_JWT_RSA_PRIVATE_KEY` | empty | The PEM itself. Real line breaks or literal `\n` sequences are both accepted. |
| `app.auth.jwt.previous-rsa-key-file` | `AUTH_JWT_PREVIOUS_RSA_KEY_FILE` | empty | Previous key during a rotation (private or `BEGIN PUBLIC KEY` PEM). |
| `app.auth.jwt.previous-rsa-key` | `AUTH_JWT_PREVIOUS_RSA_KEY` | empty | Inline form of the previous key. |
| `app.auth.jwt.generate-if-missing` | `AUTH_JWT_GENERATE_IF_MISSING` | `false` (`true` in the `dev` profile) | Generate and keep a key when none is configured. Local development only; ignored in `prod`. |
| `app.auth.jwt.generated-key-file` | `AUTH_JWT_GENERATED_KEY_FILE` | `./data/jwt-signing-key.pem` | Where a generated key is kept. |

- Set either the file or the inline value, not both; configuring both stops startup.
- With neither set, startup fails with a message naming the variables above, in every profile, unless
  `generate-if-missing` is `true`. The `prod` profile fails even then; a missing or mistyped profile therefore fails
  closed instead of signing with a throwaway key.
- With neither set and `generate-if-missing=true` (the `dev` profile and the tests), the service loads the key from
  `generated-key-file`. When the file does not exist it generates a key, writes it to a temporary file, flushes it to
  disk and links it into place without replacing anything; if another instance saved a key first, that key is loaded
  instead, so instances sharing the file publish the same JWKS. A warning is logged on every start.
- File permissions of a generated key: on POSIX file systems the file is created `0600`; on file systems with ACLs
  (Windows) its ACL grants access to the owner only; on any other file system it keeps the default permissions and a
  warning is logged. When an existing key file is loaded on a POSIX file system and is readable or writable by group
  or others, a warning recommends `chmod 600`.
- Keep the directory on persistent storage (for example a container volume) or tokens are invalidated when it is
  lost.
- A malformed key (no PEM block, invalid Base64, wrong key type, PKCS#1 or encrypted PEM, fewer than 2048 bits) stops
  startup with a message naming the property or file. Key material is never logged; only the `kid` is.

Only RSA keys are in the key set. The former HS256 secret (`spring.security.oauth2.resource-owner.jwt.signing-key`)
signed nothing and is no longer read; remove it from deployments.

### Rotating the key

1. Generate a new key.
2. Deploy with the new key as `AUTH_JWT_RSA_PRIVATE_KEY_FILE` and the old key as `AUTH_JWT_PREVIOUS_RSA_KEY_FILE`.
   New tokens are signed with the new key; `/oauth2/jwks` publishes both public keys (current first), so tokens
   signed by the old key keep verifying. The previous key never signs.
3. After the longest access-token lifetime (`app.auth.access-token-ttl`, default one hour) plus the resource servers'
   JWKS cache time has passed, remove `AUTH_JWT_PREVIOUS_RSA_KEY_FILE` and restart.

Refresh tokens are opaque database records, not JWTs, so rotating the signing key does not affect them.

## Usage Notes

- Protect client credentials; use app passwords or secrets management in production.
- Prefer the `authorization_code` flow with PKCE for browser-based clients.
- When exposing the password grant for trusted first-party applications, enforce TLS and rate limits on `/oauth2/token`.

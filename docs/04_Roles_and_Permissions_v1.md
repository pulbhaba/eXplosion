# 4. Roles and Permissions

## Role model

Roles are **independent, non-overlapping permissions**. No role implies another and there is no role hierarchy:
an account holds exactly the rights of the roles assigned to it, and a person needs all three roles to hold all
three sets of rights.

| Role | Rights | Enforced by |
|------|--------|-------------|
| `ROLE_USER` | Reader rights: the catalog, published novels and chapters. In auth, an ordinary account. | Novels service |
| `ROLE_EDITOR` | Writer rights: creating and publishing novels and chapters. | Novels service |
| `ROLE_ADMIN` | Administration only: user management and role-request approval. | Auth service (`/admin/**`) |

Consequences worth spelling out:

- `ROLE_ADMIN` does **not** include editor or reader rights. An admin-only account cannot write or read novels and
  is not treated as an editor anywhere in auth; it has to hold `ROLE_EDITOR` and `ROLE_USER` as well to do so.
- `ROLE_EDITOR` does not include reader rights, and `ROLE_USER` does not include writer rights.
- Access tokens carry a `roles` claim listing exactly the roles stored for the account. Resource servers must check
  for the specific role an action needs and must not infer one role from another.

The roles beyond `ROLE_ADMIN` and `ROLE_USER` come from configuration (`app.auth.roles`); the table above is the
`albedo` profile. `ROLE_POWER_USER` is defined there for compatibility with existing data. It is reserved, grants no
rights, and cannot be requested or assigned.

## How roles are assigned

- **Registration** (`POST /public/user/register`) always creates an enabled `ROLE_USER` account. Client-supplied
  roles are ignored.
- **Becoming a writer:** a signed-in account requests `ROLE_EDITOR`; an admin approves or rejects the request.
- **User management:** an admin grants or revokes `ROLE_USER`, `ROLE_EDITOR` and `ROLE_ADMIN` directly, and enables
  or disables accounts, under `/admin/users` (see [User management](#user-management)).
- **Bootstrap and operator changes:** the `local-user` command (see the README) creates accounts with an explicit
  role list. It assigns only the roles named, so `--role ROLE_ADMIN` creates an admin-only account.

## Authorization rules in the auth service

| Path | Rule |
|------|------|
| `/public/**`, `/login/**`, `/oauth2/**` | Open (the OAuth2 endpoints apply their own client authentication). |
| `/admin/**` | Requires `ROLE_ADMIN`. No other role or scope grants access. |
| `/user/**` | Any authenticated user account, whatever its roles. |
| `GET /user/{username}` | The account itself or a `ROLE_ADMIN`. Any other caller receives `403`, whether or not the account exists. |
| `/user/me`, `/user/me/password`, `/user/role-requests`, `/user/role-requests/me`, `/user/logout` | Act on the authenticated account only. |

`/admin/**` and `/user/**` form a stateless JSON API that accepts **bearer access tokens only**. HTTP Basic
credentials and the hosted-login session cookie do not authorise these paths (`401`), so credentials a browser
attaches on its own cannot drive them and cross-site request forgery is not a vector. Form login and the session
exist only for the OAuth2 authorization-code flow.

`/user/**` acts on user accounts. A token whose subject is a registered OAuth client (for example one issued by the
`client_credentials` grant) is not an account and receives `403`, even if an account shares the client's id.
Registration rejects usernames equal to a registered client id and the reserved username `me` (`400`).

Account records never include the password or its hash, and error responses never include a stack trace.

## Account self-service

Every signed-in user account, whatever its roles, manages its own profile and password under `/user/me`. Bearer
access token only; client-credentials tokens receive `403`. Errors use the common error body.

### Account shape (`AccountDto`)

```json
{
  "id": 100004,
  "username": "reader01",
  "firstName": "Reader",
  "lastName": "One",
  "emailAddress": "reader01@example.com",
  "displayName": "Night Owl",
  "roles": ["ROLE_EDITOR", "ROLE_USER"],
  "createdTime": "2026-12-20T10:15:30.123456"
}
```

`roles` is sorted by name. `firstName`, `lastName`, `emailAddress` and `displayName` are `null` when unset. The
password and its hash are never included.

### Display name

The display name (pen name) is the account's public name: it is issued as the access token's `name` claim (see
`05_JWT_Token_Generation_v1.md`) and shown, for example, as a novel's author. It is optional and not unique. The
value is trimmed; a blank value means unset. When set it is 1–50 characters (Unicode code points) and must not
contain control characters, line/paragraph separators, lone surrogates, private-use code points, or invisible
format characters (bidi embeddings, overrides and isolates, zero-width spaces, the byte-order mark). A zero-width
joiner (U+200D) or non-joiner (U+200C) is allowed when it is not the first character and either follows a virama
(canonical combining class 9; a ZWJ may also follow a ZWNJ that follows a virama), whatever comes next, or sits
between two visible characters (a letter, mark, number, punctuation or symbol; invisible fillers such as U+3164 and
a variation selector that does not modify a visible character do not count). This lets Sinhala, Malayalam and other
Indic names and emoji sequences through; any other joiner, including one next to a space, is refused. The same
rules apply to `firstName` and `lastName`.

This follows the albedo-novels pen-name rule, with one difference: the service checks character categories with the
JVM's Unicode data (Unicode 13.0 on Java 17), so it does not refuse code points that data treats as unassigned, and
counts them as visible. Characters added in later Unicode versions, such as newer emoji and their ZWJ sequences, are
therefore accepted; albedo-novels, on Unicode 15.0 data, still refuses code points that are really unassigned. The
virama list is fixed from Unicode 15.0 data.

`emailAddress` uses a stricter check: it refuses every hidden character listed above, zero-width joiners and
non-joiners included, because an invisible joiner would make a look-alike of another address.

### GET `/user/me`

Returns the caller's `AccountDto`. `404 Not Found` if the account behind the token no longer exists.

### PATCH `/user/me`

Partial update of `displayName`, `firstName`, `lastName` and `emailAddress`; returns the updated `AccountDto`.

- A field left out is unchanged. `displayName`, `firstName` and `lastName` sent as `null` or blank are cleared.
- Values are trimmed. `firstName` and `lastName` are at most 100 characters.
- `emailAddress` cannot be cleared; it must look like an address (`local@domain`, no spaces, at most 254
  characters).
- `400 Bad Request` for any invalid value or for any other field, such as `username`, `roles` or `password`; nothing
  is changed.
- `409 Conflict` when `emailAddress` is already used by another account (compared case-insensitively). Registration applies
  the same check. There is no database constraint, so addresses duplicated before this check existed are kept, and
  two simultaneous requests could still both succeed.

```json
{"displayName": "Night Owl", "emailAddress": "owl@example.com"}
```

### PUT `/user/me/password`

Request body `{"currentPassword": "...", "newPassword": "..."}`. Returns `204 No Content`.

- `400 Bad Request` when `currentPassword` is missing or `newPassword` breaks the registration password policy (at
  least 12 characters, no whitespace, an uppercase and a lowercase letter, a digit and a symbol).
- `403 Forbidden` when `currentPassword` is wrong, or the account is locked or disabled. A wrong current password
  counts as a failed sign-in for the account lockout.
- On success the new password is stored with the configured `PasswordEncoder`, and the account is signed out
  everywhere it can renew access:
  - every stored OAuth2 authorization of the account is deleted, so all of its refresh tokens (password,
    authorization-code and mobile PKCE) stop working;
  - every hosted-login session of the account (form or social login) is expired. The next request on such a
    session is logged out and redirected to `/login`, so it cannot obtain a new authorization code without the new
    password. The sessions are stored in the database and expired there, so this holds on every replica.
- Access tokens already issued, including the one used for this call, stay valid until they expire
  (`app.auth.access-token-ttl`); the client should sign in again with the new password.

## Role requests

Decision (2026-12-20): role requests are limited to `ROLE_EDITOR`. `ROLE_ADMIN` and every other role can never be
requested or granted through a role request.

### POST `/user/role-requests`

Any authenticated account. Request:

```json
{
  "requestedRole": "ROLE_EDITOR",
  "evidence": "Why the account should be able to write."
}
```

- `200 OK` with the created request (`status: "PENDING"`).
- `400 Bad Request` when `requestedRole` is missing or anything other than `ROLE_EDITOR`, when the account already
  holds `ROLE_EDITOR`, or when the account already has a pending request.

### GET `/user/role-requests/me`

Lists the authenticated account's own requests, newest first.

### GET `/admin/promotions`

`ROLE_ADMIN` only. Lists requests, optionally filtered with `?status=PENDING|APPROVED|REJECTED`.

### POST `/admin/promotions/{id}/approve`

`ROLE_ADMIN` only. Optional body `{"reason": "..."}`.

- Adds `ROLE_EDITOR` to the account and keeps every role it already holds.
- Idempotent: approving an already approved request returns that request unchanged with `200 OK`.
- `400 Bad Request` for a rejected request or a stored request for a role other than `ROLE_EDITOR`; `404` for an
  unknown id.
- The approving admin's own roles are not changed.

### POST `/admin/promotions/{id}/reject`

`ROLE_ADMIN` only. Optional body `{"reason": "..."}`. Marks a pending request rejected and leaves the account's roles
untouched. `400 Bad Request` if the request is already resolved.

### Response shape (`RoleUpdateRequestDto`)

```json
{
  "id": 44,
  "username": "reader01",
  "firstName": "Reader",
  "lastName": "One",
  "requestedRole": "ROLE_EDITOR",
  "evidence": "Why the account should be able to write.",
  "status": "APPROVED",
  "resolvedBy": "admin",
  "resolvedAt": "2026-12-20T10:15:30",
  "resolutionReason": "approved"
}
```

A newly granted role appears in the next access token issued to the account, including on the `refresh_token`
grant (see `05_JWT_Token_Generation_v1.md`).

## User management

`ROLE_ADMIN` only, bearer access token only. Every change takes effect for the account at its next token: the
`roles` claim is read from the database on the `password`, `authorization_code` and `refresh_token` grants, and a
disabled account can neither sign in nor refresh. An access token issued before the change stays valid until it
expires (`app.auth.access-token-ttl`).

### Account shape (`AdminUserDto`)

```json
{
  "id": 100004,
  "username": "reader01",
  "firstName": "Reader",
  "lastName": "One",
  "emailAddress": "reader01@example.com",
  "displayName": "Night Owl",
  "roles": ["ROLE_EDITOR", "ROLE_USER"],
  "enabled": true,
  "locked": false,
  "mfaEnabled": true,
  "createdTime": "2026-12-20T10:15:30.123456",
  "lastUpdatedTime": "2026-12-20T11:02:07.654321"
}
```

`roles` is sorted by name. `locked` is `true` while the failed-login lockout blocks sign-in (evaluated with the
application clock). `mfaEnabled` is `true` when the account has two-step sign-in turned on; a setup that was started
but not confirmed does not count. `firstName`, `lastName`, `emailAddress` and `displayName` are `null` when the
account has none. The password, its hash and other secrets are never included.

### GET `/admin/users`

Lists accounts ordered by `username` (ascending).

| Parameter | Meaning |
|-----------|---------|
| `query` | Optional. Case-insensitive substring match on `username`, `emailAddress`, `firstName`, `lastName` or `displayName`. `%` and `_` are matched literally. |
| `role` | Optional. `ROLE_USER`, `ROLE_EDITOR` or `ROLE_ADMIN`; only accounts holding that role. |
| `enabled` | Optional. `true` or `false`. |
| `page` | Zero-based page number, default `0`. |
| `size` | Page size, `1`–`100`, default `20`. |

Filters combine with AND. Response:

```json
{
  "items": [],
  "total": 42,
  "page": 0,
  "size": 20
}
```

`items` holds `AdminUserDto` records and `total` counts every match across all pages. `400 Bad Request` for a negative
`page`, a `page` so large that `page × size` exceeds 2,147,483,647, a `size` outside `1`–`100`, an unsupported `role`,
or a value that is not of the parameter's type.

### GET `/admin/users/{username}`

Returns one `AdminUserDto`. `404 Not Found` for an unknown username.

### PUT `/admin/users/{username}/roles/{role}`

Grants `role` and returns the updated `AdminUserDto`. No request body. Granting a role the account already holds
changes nothing and still returns `200 OK`. Every other role the account holds is kept.

If the account has a pending role request for the granted role, that request is marked `APPROVED` with the acting
admin as `resolvedBy`, so the request queue and the account's own request history agree with its roles.

### DELETE `/admin/users/{username}/roles/{role}`

Revokes `role` and returns the updated `AdminUserDto`. Revoking a role the account does not hold changes nothing
and still returns `200 OK`. After `ROLE_EDITOR` is revoked the account may open a new role request for it.

For both role endpoints `role` must be exactly `ROLE_USER`, `ROLE_EDITOR` or `ROLE_ADMIN`; anything else, including
the reserved `ROLE_POWER_USER`, is `400 Bad Request`. An unknown username is `404 Not Found`.

### PUT `/admin/users/{username}/enabled`

Request body `{"enabled": true}` or `{"enabled": false}`. Enables or disables the account and returns the updated
`AdminUserDto`. Repeating the current state changes nothing and returns `200 OK`. `400 Bad Request` when `enabled` is
missing or is not a JSON boolean (strings and numbers such as `"false"` or `0` are refused); `404 Not Found` for an
unknown username. Enabling an account does not clear a failed-login lockout.

### DELETE `/admin/users/{username}/mfa`

Resets two-step sign-in (MFA) for a user who lost both the authenticator and the recovery codes, and so cannot
sign in or reach the self-service screens (an emailed password reset does not help, as sign-in still asks for a
code). No request body. Confirm the user's identity out of band first.

- Removes the authenticator secret, a pending setup and every recovery code. In the same transaction it deletes
  every stored OAuth2 authorization of the account (refresh tokens included); the account's hosted-login sessions
  are ended once that has committed. A second sign-in step the user had pending at `/login/mfa` cannot complete
  afterwards. Access tokens already issued stay valid until they expire.
- Returns `200 OK` with the updated `AdminUserDto` (`mfaEnabled: false`). The user then signs in with the password
  alone and can set two-step sign-in up again.
- `404 Not Found` for an unknown username.
- `409 Conflict` when the account has neither two-step sign-in nor a pending setup (an account with only a pending
  setup has it cleared and gets `200 OK`).
- `409 Conflict` when the target is the administrator's own account: their own two-step sign-in is turned off
  through the self-service `POST /user/me/mfa/disable`, which asks for the password and a code.

The server command line `local-user mfa-reset` does the same without the session ending and remains for when no
administrator can sign in.

### Last administrator

The last enabled account holding `ROLE_ADMIN` cannot lose `ROLE_ADMIN` and cannot be disabled, whether the request
comes from that account or from another one: `409 Conflict`. A disabled account does not count as an administrator.
The check and the change run in one transaction that first takes a database lock shared by every user-management
change, so concurrent requests cannot each remove what the other counted as the remaining administrator. The
`local-user` command does not take part in this guard.

### Errors and audit

Errors use the common body:

```json
{
  "message": "The last enabled administrator cannot be disabled.",
  "statusCode": 409,
  "data": {"error": "409 The last enabled administrator cannot be disabled."}
}
```

Each grant, revoke, enable and disable is logged at `INFO` with the acting admin, the target account, the action and
whether anything changed. An MFA reset is logged at `INFO` with the acting admin, the target account and how many
authorizations and sessions it revoked; no secret or code is logged.

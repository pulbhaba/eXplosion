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

`ROLE_POWER_USER` remains in the `Role` enum for compatibility with existing data. It is reserved, grants no rights,
and cannot be requested.

## How roles are assigned

- **Registration** (`POST /public/user/register`) always creates an enabled `ROLE_USER` account. Client-supplied
  roles are ignored.
- **Becoming a writer:** a signed-in account requests `ROLE_EDITOR`; an admin approves or rejects the request.
- **Bootstrap and operator changes:** the `local-user` command (see the README) creates accounts with an explicit
  role list. It assigns only the roles named, so `--role ROLE_ADMIN` creates an admin-only account.

## Authorization rules in the auth service

| Path | Rule |
|------|------|
| `/public/**`, `/login/**`, `/oauth2/**` | Open (the OAuth2 endpoints apply their own client authentication). |
| `/admin/**` | Requires `ROLE_ADMIN`. No other role or scope grants access. |
| `/user/**` | Any authenticated user account, whatever its roles. |
| `GET /user/{username}` | The account itself or a `ROLE_ADMIN`. Any other caller receives `403`, whether or not the account exists. |
| `/user/role-requests`, `/user/role-requests/me`, `/user/logout` | Act on the authenticated account only. |

`/admin/**` and `/user/**` form a stateless JSON API that accepts **bearer access tokens only**. HTTP Basic
credentials and the hosted-login session cookie do not authorise these paths (`401`), so credentials a browser
attaches on its own cannot drive them and cross-site request forgery is not a vector. Form login and the session
exist only for the OAuth2 authorization-code flow.

`/user/**` acts on user accounts. A token whose subject is a registered OAuth client (for example one issued by the
`client_credentials` grant) is not an account and receives `403`, even if an account shares the client's id.
Registration rejects usernames equal to a registered client id (`400`).

Account records never include the password or its hash, and error responses never include a stack trace.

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

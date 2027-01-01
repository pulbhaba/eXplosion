# 17. OpenID Connect

eXplosion is an OpenID Provider (OpenID Connect Core 1.0) for clients that use the `authorization_code` grant.
Standard OIDC client libraries can discover it, sign users in through the hosted login page, read the ID token,
call userinfo and sign the user out again.

## Endpoints

| Endpoint | URL | Notes |
| --- | --- | --- |
| Discovery | `GET /.well-known/openid-configuration` | Provider metadata. |
| Authorization server metadata | `GET /.well-known/oauth-authorization-server` | RFC 8414 form of the same metadata. |
| Authorization | `GET /oauth2/authorize` | Hosted login, then a code for the client's redirect URI. |
| Token | `POST /oauth2/token` | Returns `id_token` when `openid` was granted. |
| JWKS | `GET /oauth2/jwks` | Keys that verify ID tokens and access tokens. |
| Userinfo | `GET` or `POST /userinfo` | Bearer access token with `openid`. |
| End-session | `GET` or `POST /connect/logout` | RP-initiated logout. |

The discovery document lists the issuer (`app.auth.issuer`), every endpoint above, `scopes_supported`
(`openid`, `profile`, `email`), the supported grant types, response types (`code`), PKCE methods (`S256`), and
the ID token signing algorithm (`RS256`). Dynamic client registration is disabled; clients are configured under
`app.auth.clients[<i>].*` (see [Client Configuration](05_JWT_Token_Generation_v1.md#client-configuration)).

Set `app.auth.issuer` to the public URL of the service (for example `https://auth.example.com`). The issuer in the
discovery document, the endpoint URLs and the `iss` claim of every token all come from it, and clients reject an
ID token whose `iss` differs from the URL they discovered.

## Registering an OIDC client

An OIDC client needs the `authorization_code` grant, at least one redirect URI and the `openid` scope; add
`profile` and `email` for the matching userinfo claims. Register post-logout redirect URIs for end-session.

```
app.auth.clients[0].client-id=web-app
app.auth.clients[0].type=public
app.auth.clients[0].grant-types=authorization_code,refresh_token
app.auth.clients[0].redirect-uris=https://app.example.com/callback
app.auth.clients[0].post-logout-redirect-uris=https://app.example.com/signed-out
app.auth.clients[0].scopes=openid,profile,email,read
```

Public clients must use PKCE (`code_challenge_method=S256`); confidential clients may and should.

## ID token

The token endpoint returns an `id_token` with the access token when the authorization code was issued for a
request that included `openid`. Send a `nonce` on the authorization request and check it in the ID token.

| Claim | Value |
| --- | --- |
| `iss` | The configured issuer. |
| `sub` | The account's subject or username, by the client's `subject-type` (see [Subject](05_JWT_Token_Generation_v1.md#subject)); the same as the access token's and userinfo's `sub`. |
| `preferred_username` | The account's username, whatever the subject type. |
| `aud` | The client id only. The client's configured `audiences` apply to access tokens, not ID tokens. |
| `azp` | The client id. |
| `iat`, `exp` | Issue and expiry time. |
| `nonce` | The `nonce` of the authorization request, when one was sent. |
| `auth_time` | The time of the hosted-login session's latest request as the session registry records it: the sign-in time or later. Use `prompt=login` or `max_age=0` to force a fresh sign-in. |
| `sid` | A hash of the hosted-login session id, used by end-session. |

ID tokens are signed with the same RSA key as access tokens (`RS256`, `kid` in the header). They carry no
`roles` or profile claims; read those from the access token and userinfo.

A refreshed token response for an authorization that holds `openid` includes a new ID token with the same
`auth_time` and `sid`.

The `password` grant is unchanged: it never grants `openid` and returns no ID token, so its access tokens cannot
call userinfo.

## Userinfo

Call userinfo with an access token whose granted scopes include `openid`:

```
GET /userinfo
Authorization: Bearer <access_token>
```

The claims are read from the account as it is stored now, and only those of the granted scopes are returned:

| Scope | Claims |
| --- | --- |
| `openid` | `sub`: the account's subject for a client with the default `opaque` subject type, its username for a `username` client; always equal to the ID token's `sub`. |
| `profile` | `name` (the display name, or the username when none is set, as in the access token's `name`), `preferred_username` (the username), and `given_name` and `family_name` when set. |
| `email` | `email` and `email_verified`, when the account has an address. |

`email_verified` is the account's stored flag, read when userinfo is called: `true` only after the owner used a
verification link sent to the current address (see
[Email verification](07_Security_Considerations_v1.md#email-verification)), or when a social sign-up created the
account from a provider-verified address. Any change of the address makes it `false` again at once. Accounts that
existed before the V8 migration start unverified. ID tokens carry no `email` or `email_verified` claim; read them
from userinfo.

Errors:

- `401` with `WWW-Authenticate: Bearer error="invalid_token"`: missing, malformed, expired or revoked access token,
  or an account that was deleted or disabled.
- `403` with `error="insufficient_scope"`: the access token was granted without `openid` (for example any
  password-grant token).

## End-session (logout)

RP-initiated logout ends the user's hosted-login session and sends the browser back to the client:

```
GET /connect/logout?id_token_hint=<id_token>
    &client_id=web-app
    &post_logout_redirect_uri=https://app.example.com/signed-out
    &state=<opaque value>
```

- `id_token_hint` is required: an ID token this server issued to the client.
- `post_logout_redirect_uri` is optional. It must exactly match one of the client's
  `post-logout-redirect-uris`; any other value is refused with `400 invalid_request` and no redirect, so the
  endpoint cannot be used as an open redirect. Without it the browser is sent to `/`, or, with
  `app.auth.application-sign-in-url` set, to a page that says the person is signed out.
- `state` is returned unchanged on the redirect.
- When the browser's session belongs to the ID token's account and session (`sid`), that session is invalidated.
  This works for both subject types.

End-session ends the hosted-login session only. Tokens already issued stay valid until they expire; revoke a
refresh token with `POST /oauth2/revoke` or call `POST /user/logout` to revoke the access token as well.

## Albedo profile

The Albedo clients use `subject-type=username`, so their ID tokens, access tokens and userinfo keep the username as
`sub`; see the [migration path](05_JWT_Token_Generation_v1.md#migration-path-for-existing-subjects) for moving a
client to the opaque subject. Under the `albedo` profile only `albedo-client` is registered with `openid` (and `profile`), and no Albedo client
has post-logout redirect URIs, so its end-session requests can only redirect to `/`. Add
`app.auth.clients[<i>].post-logout-redirect-uris` to a client before using end-session from it.

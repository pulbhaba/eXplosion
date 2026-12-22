# 7. Security Considerations

## Data Encryption

Describe how passwords and sensitive data will be encrypted.

## Password storage

Account passwords and the secrets of confidential OAuth clients are stored as one-way hashes, never in
plain text. Every hash carries its algorithm as a prefix (`{argon2}...`, `{bcrypt}...`), so hashes of
different algorithms and parameters can live side by side.

### Algorithm and parameters

New hashes use **Argon2id** by default, with the OWASP minimum parameters: 19 MiB of memory (19456 KiB),
2 iterations, 1 lane, 16-byte salt, 32-byte hash. The algorithm and its parameters are set with
`app.auth.password-hashing.*`:

| Property | Environment variable | Default |
| --- | --- | --- |
| `app.auth.password-hashing.algorithm` (`argon2id` or `bcrypt`) | `APP_AUTH_PASSWORD_HASHING_ALGORITHM` | `argon2id` |
| `app.auth.password-hashing.argon2.memory-kib` | `APP_AUTH_PASSWORD_HASHING_ARGON2_MEMORY_KIB` | `19456` |
| `app.auth.password-hashing.argon2.iterations` | `APP_AUTH_PASSWORD_HASHING_ARGON2_ITERATIONS` | `2` |
| `app.auth.password-hashing.argon2.parallelism` | `APP_AUTH_PASSWORD_HASHING_ARGON2_PARALLELISM` | `1` |
| `app.auth.password-hashing.bcrypt.strength` (4 to 31) | `APP_AUTH_PASSWORD_HASHING_BCRYPT_STRENGTH` | `12` |

`argon2.salt-length` (16) and `argon2.hash-length` (32) can also be set. A value out of range fails
startup. The `local-user` command line uses the same settings.

### Measurement

Time to verify one password (average of 20 after 5 warm-up runs, one thread, Java 17, Spring Security
6.5 with BouncyCastle 1.87) on an Intel Core i7-8550U laptop (4 cores, 8 threads, 1.8 GHz base). The
machine was running other builds at the time (load average about 12), so the absolute times are
higher than on an idle machine; the ratios are what matter.

| Algorithm and parameters | Time per hash |
| --- | --- |
| BCrypt cost 10 (the earlier default) | 318 to 662 ms |
| BCrypt cost 12 | 1759 to 1900 ms |
| Argon2id m=16 MiB, t=2, p=1 (Spring Security 5.8 defaults) | 197 to 209 ms |
| **Argon2id m=19 MiB, t=2, p=1 (default)** | **193 to 197 ms** |
| Argon2id m=46 MiB, t=1, p=1 | 291 to 354 ms |
| Argon2id m=64 MiB, t=3, p=1 | 1085 to 1140 ms |

The default costs about as much CPU time as the earlier BCrypt cost 10 or less, while the 19 MiB of
memory per hash makes guessing on GPUs and dedicated hardware far more expensive. Each concurrent
sign-in holds that memory briefly, so 50 parallel sign-ins need about 1 GiB of heap on top of the
service's usual use; size the heap, or lower the memory cost, for the expected login rate. Measure on
the target hardware before raising the parameters: aim for well under one second per sign-in under
the expected load.

### Upgrading stored hashes

- Stored hashes of every format Spring Security reads keep verifying, including the `{bcrypt}` cost 10
  hashes written before Argon2id became the default.
- After a successful password sign-in (hosted `/login` form, HTTP Basic, and the `password` grant) a
  hash in another algorithm, or with weaker parameters than configured, is re-encoded with the current
  settings and saved. A wrong password never changes the stored hash. With MFA the hash is re-encoded
  once the password step succeeds, before the code is checked.
- The re-encoded hash replaces the stored one only while that is still the hash that was verified, so a
  password change or reset at the same moment is never overwritten. A re-encoding is not a password
  change: it does not revoke tokens or end sessions.
- Changing `algorithm` (for example back to `bcrypt`) or raising a parameter upgrades every account the
  same way on its next sign-in. Accounts that never sign in keep their old hash.
- Confidential client secrets use the same encoder. Startup provisioning (`app.auth.clients`) keeps a
  stored secret hash while it still matches the configured secret, so restarts do not rehash it; the
  Authorization Server re-encodes an outdated client secret hash on the client's next successful
  authentication.

## Production-required settings

With the `prod` profile active the service refuses to start while a development fallback is in place: a generated or
missing JWT signing key, a missing or publicly known MFA encryption key, the default password-reset secret and salt,
the default database password, a wildcard or (with a browser client) empty CORS origin list, and development or
too short client secrets. All failures are reported at once. The full list, the exact rules, and how to store and
rotate the MFA key, signing key, provider secrets and database password are in
[`15_Configuration_and_Deployment_Reference_v1.md`](15_Configuration_and_Deployment_Reference_v1.md#production-required-settings).

## Token Storage

Explain where and how JWT tokens will be stored (e.g., in cookies, local storage).

## Cross-origin requests (CORS)

Browsers may call the service from another origin only when that origin is in the allowlist. The
policy covers the bearer-token API (`/admin/**`, `/user/**`), the rest of the application
(`/public/**`, the hosted login), the authorization server endpoints (`/oauth2/token` and the other
`/oauth2/**` endpoints) and the preflight (`OPTIONS`) requests of every endpoint. A browser page on an
allowed origin can read the token endpoint's responses; a request from any other origin is refused
with `403`.

| Property | Environment variable | Default |
| --- | --- | --- |
| `app.auth.cors.allowed-origins` | `APP_AUTH_CORS_ALLOWED_ORIGINS` | empty: no other origin |
| `app.auth.cors.allowed-methods` | `APP_AUTH_CORS_ALLOWED_METHODS` | `GET,HEAD,POST,PUT,PATCH,DELETE,OPTIONS` |
| `app.auth.cors.allowed-headers` | `APP_AUTH_CORS_ALLOWED_HEADERS` | `*` |

- Values are comma separated. An origin is `scheme://host[:port]` and must match exactly: scheme,
  host and port all count (`https://app.example.com` does not allow `http://app.example.com` or
  `https://app.example.com:8443`).
- A request whose `Origin` is not listed, including a preflight, is refused with 403 before any
  endpoint runs, and gets no `Access-Control-Allow-Origin` header. A request whose `Origin` matches the
  host and port the service sees is same-origin and is not checked.
- Credentials (cookies, HTTP authentication) are never allowed cross-origin
  (`Access-Control-Allow-Credentials` is not sent). Cross-origin API calls carry a bearer token in the
  `Authorization` header; the hosted login session cookie is never usable from another origin.
- A wildcard (`*`) allows every origin. It is meant for local experiments only: when the `prod` profile
  is active and the allowed origins contain `*`, startup fails.
- Behind a reverse proxy that serves the frontend and forwards `/api/...` to this service, the browser's
  `Origin` is the frontend's origin, while the host and port the service sees come from the proxied
  `Host` header and `X-Forwarded-Proto`. When they differ (for example nginx passing `Host $host`,
  which drops a non-default port, or a dev-server proxy that rewrites the host), the call counts as
  cross-origin: list the frontend's public origin.

### Albedo profile

The `albedo` profile (from the albedo-auth overlay) reads the Albedo web frontend's origins from `APP_AUTH_CORS_ALLOWED_ORIGINS`. With
the `dev` profile as well and the variable unset, it allows the local frontend dev server
(`http://localhost:8081` and `http://127.0.0.1:8081`, from `app.auth.albedo.dev-cors-allowed-origins` in
the overlay's `config/application-dev.properties` in [albedo-auth](https://github.com/pulbhaba/albedo-auth)). Outside `dev`, set the variable to the frontend's public origin, for example
`APP_AUTH_CORS_ALLOWED_ORIGINS=https://albedo.example.com`.

## Multi-factor authentication (TOTP)

Accounts can turn on two-step sign-in with an authenticator app. It is optional per account.

### Codes

- TOTP per RFC 6238: HMAC-SHA1, 6 digits, 30-second time step, 160-bit random secret. A code of the
  current step or one step either side is accepted, to allow for clock drift.
- Replay protection: the time step of the last accepted code is stored (`user_mfa.last_used_step`),
  and a code for that step or an earlier one is refused. The MFA row is locked while a code is
  checked, so two parallel requests cannot both use the same code.
- 10 recovery codes per generation (format `xxxxx-xxxxx`), shown once. Each one works once in place of
  an authenticator code. Regenerating them replaces all earlier codes. Input is compared after removing
  case, spaces and hyphens.

### Storage

- The secret is encrypted with AES-256-GCM (random 12-byte IV per encryption, 128-bit tag) under
  `app.auth.mfa.encryption-key` before it is stored. A database dump alone does not reveal it. The
  account id is the additional authenticated data, so a stored secret only decrypts for its own
  account and cannot be copied to another row.
- The key is Base64 of 32 random bytes (`openssl rand -base64 32`). Outside the `dev` and `test`
  profiles the service does not start without it. A key that is set but invalid fails startup in every
  profile, so a placeholder is never silently replaced by the publicly known development key that the
  `dev` and `test` profiles use when no key is set.
- Changing or losing the key makes stored secrets unreadable; affected users need an administrator reset
  (`DELETE /admin/users/{username}/mfa`, or `local-user mfa-reset` when no administrator can sign in). Back the
  key up, stored apart from the database backup. Losing it never bypasses MFA: codes are refused until an
  administrator resets the account. See
  [production settings](15_Configuration_and_Deployment_Reference_v1.md#protected-storage-and-rotation).
- Recovery codes are stored as HMAC-SHA256 of the account id and the code, keyed with a key derived
  from the encryption key. A code carries 50 random bits, so a plain unsalted hash could be cracked
  offline for every account at once; with the key kept out of the database a dump does not allow
  that, and equal codes of two accounts give different hashes. A used code keeps its row with
  `used_at` set.

### Enforcement

- Every way a password signs in asks for a code when the account has MFA: the password grant
  (`mfa_code` parameter, errors `mfa_required` and `invalid_mfa_code`), the hosted `/login` form (second
  step at `/login/mfa`, pending for 5 minutes, session id rotated when it completes) and social login
  linked to the account (the same second step). HTTP Basic credentials of an MFA account are refused.
- Wrong codes count toward the account lockout. For an MFA account only a completed sign-in resets the
  failure count, so the password step alone cannot be used to clear it. `POST /login/mfa` is rate
  limited per client IP.
- Setting up, turning off and regenerating codes need the current password; turning off and
  regenerating also need a valid code. Wrong codes there count toward the lockout too, so a stolen
  access token plus the password does not allow unlimited guessing, and a locked account is refused.
- A pending second step at `/login/mfa` ends (back to `/login?expired`) when the account's password
  changed since the first step, as a password change or reset cannot reach a session that is not
  signed in yet. When MFA was turned off or reset meanwhile, it ends with a redirect to `/login`
  without counting a failure.
- An administrator can reset another account's MFA (`DELETE /admin/users/{username}/mfa`) for a user who
  lost the authenticator and the recovery codes. The reset revokes the account's refresh tokens and stored
  authorizations in the same transaction and then ends its hosted-login sessions. An administrator
  cannot reset their own MFA this way; that needs the password and a code through the self-service disable.
- Enabling MFA revokes the account's refresh tokens, stored authorizations and hosted-login sessions,
  so a session an attacker may already hold does not survive. Enabling and the revocation of tokens
  commit together: if the revocation fails, MFA stays off (no unseen recovery codes), and a wrong code
  revokes nothing. Sessions are expired once that has committed. The web app signs the user out after the
  recovery codes are saved.

### Known limitations

- Access tokens already issued stay valid until they expire (default one hour) after MFA is enabled or
  reset; only refresh tokens and sessions are revoked.
- `local-user mfa-reset` cannot end hosted-login sessions of the running service; they end on their
  own or when the service restarts.

## Email verification

An account's email address counts as verified (`users.email_verified`) only after its owner opened a link sent to
that address, or when a social sign-up created the account from an address the provider asserts is verified
(see [Account linking policy](11_Social_Login_v1.md#account-linking-policy)). Accounts that existed before the V8
migration start unverified.

Flow:

1. The signed-in user calls `POST /user/me/email-verification` (bearer token). The service stores a new link and
   hands it to the notification provider, which sends it to the account's current address. `202` when sent; `409`
   when the account has no address or it is already verified; `429` when the account asked less than
   `app.auth.email-verification.resend-interval` ago.
2. The link is `<app.auth.email-verification.link-base-url>/<token>`. That page (in the client application) reads
   the token and posts it to `POST /public/email-verification` with `{"token": "<token>"}`. Opening the link alone
   changes nothing, so mail scanners that follow links do not use it up.
3. The service marks the address verified and answers `200 {"message": "Email address verified."}`.

The link:

- carries 32 random bytes (Base64url). Only their SHA-256 hash is stored (`email_verification_tokens`), so a copy
  of the database holds no usable link;
- expires after `app.auth.email-verification.token-ttl` (default 24 hours);
- is single-use: one conditional update consumes it in the transaction that sets the flag, so of two concurrent
  uses only one succeeds;
- is bound to the address it was sent to. The account row is locked while the link is used, as during an address
  change, and the link is refused once the account's address differs;
- replaces the account's earlier unused links, which stop working.

Errors of `POST /public/email-verification` are `400` with a message that tells the cases apart: an unknown link
(`This email verification link is invalid.`), a used one (`... has already been used.`), an expired one
(`... has expired. Ask for a new one.`) and one sent to an address the account no longer has (`... was sent to an
address the account no longer uses.`). The endpoint is rate limited per client address like the other public
endpoints.

Every change of the address, by self-service (`PATCH /user/me`), administration or the command line, clears the
flag; sending the same address again keeps it. The `User` entity's `setEmailAddress` does this, so no path can
skip it. The OpenID Connect `email_verified` claim (userinfo) is the stored flag.

The message goes through the notification provider of password resets (`notification.active-provider`): logged
with `logging`, sent by the active email provider with `email`. With `sms` nothing is sent, since only a message to
the address proves control of it.

## When account changes take effect

Access tokens are signed JWTs that resource servers check on their own, so most account changes reach an access
token that is already issued only when it expires (`app.auth.access-token-ttl`, default one hour). The table lists
what each change does at once:

| Change | At once | Only with the next token |
| --- | --- | --- |
| Disable (`PUT /admin/users/{username}/enabled`, `local-user disable`) | Password grant and hosted login are refused. The refresh grant and a new authorization code are refused at the token endpoint (`invalid_grant`). Userinfo answers `401 invalid_token`. | Issued access tokens stay valid until they expire, on resource servers and on this service's `/user/**` and `/admin/**` (which do not re-read the account). Refresh tokens and hosted-login sessions are not deleted, but cannot produce new tokens. |
| Password change (`PUT /user/me/password`) or reset (`POST /public/change-password/`) | Every stored authorization of the account (refresh tokens, authorization codes) is deleted and its hosted-login sessions end (`CredentialRevocation`). Userinfo with an earlier access token answers `401`, since its authorization is gone. | Issued access tokens stay valid until they expire, on resource servers and on `/user/**` and `/admin/**`. |
| Role change (grant, revoke, approved role request) | Nothing is revoked. | The `roles` claim is read when a token is issued, so the next token (for example from the refresh grant) has the new roles. Until then issued access tokens keep the old roles, here too: `/admin/**` checks the token's roles, so a revoked `ROLE_ADMIN` keeps admin access until its token expires. |
| Email change (`PATCH /user/me`) | `email_verified` is cleared and userinfo returns the new address with `email_verified: false`. Verification links sent to the old address stop working. | Nothing else: access and ID tokens carry no email claims. |
| MFA reset (`DELETE /admin/users/{username}/mfa`) and MFA enable | Like a password change: stored authorizations are deleted and hosted-login sessions end. | Issued access tokens stay valid until they expire. |
| MFA reset from the command line (`local-user mfa-reset`) | Stored authorizations are deleted. | Hosted-login sessions are not ended by the command; issued access tokens stay valid until they expire. |
| Logout (`POST /user/logout`) | The access token's `jti` is recorded as revoked and the refresh token sent with it is revoked. This service refuses that access token at once. | Resource servers that only check the signature keep accepting the access token until it expires. |

To cut off an account at once everywhere, disable it and keep access tokens short-lived; resource servers that
need immediate effect must ask this service (for example userinfo) instead of trusting the token alone.

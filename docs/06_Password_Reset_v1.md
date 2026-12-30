# 6. Password Reset

The password reset flow in the codebase is fully implemented through the
`PublicController` and `PasswordServiceImpl` classes. It provides a
two-step process: generating an encrypted reset token and using that token
to set a new password.

## Hosted Pages

An application needs no pages of its own. Once `app.auth.password-reset.sign-in-link` is `true`, the hosted sign-in
page links to them with "Forgot your password?". It is `false` by default, because the link is of no use until these
two settings are made:

- A notification provider. With the default, `logging`, nothing is sent.
- `app.auth.password-reset.link-base-url`: this service's own address with `/password-reset`, so that the email leads to
  the hosted page. By default it leads to `{notification.frontend-url}/password-reset`, a page that the application then
  has to provide.

| Address | What it does |
|---|---|
| `GET`, `POST /password-reset` | Asks for the username and sends the link. The answer is the same for every username. |
| `GET`, `POST /password-reset/{key}` | Sets a new password with the key of the link. Opening the link changes nothing. |

Both forms need a CSRF token. The first shares the rate limit of `GET /public/user/{username}/reset-password`.

A reset also ends the lockout after too many wrong passwords, except for an account with MFA: there the lockout limits
guesses at the code too, so it ends only with time or a completed sign-in.

After a reset, "Sign in" leads to `app.auth.password-reset.sign-in-url`. The default `/login` returns to the
application only in the browser where the sign-in was started. Set it to the application's own address if people
often open the link on another device.

## Components Involved

- `PublicController` (`auth-api/src/main/java/com/akbo/auth/api/controller/PublicController.java`)
    - `GET /public/user/{username}/reset-password`
    - `POST /public/change-password/`
- `PasswordServiceImpl` orchestrates token issuance, encryption, and password updates.
- `PasswordResetNotificationService` interface defines the notification contract.
- The system uses a **Composite** pattern to support multiple active notification channels simultaneously.
- Supported Providers:
    - **SMTP:** Uses standard Spring Mail (`notification.email.provider=smtp`).
    - **SendGrid:** Uses SendGrid API (`notification.email.provider=sendgrid`).
    - **AWS SES:** Uses Amazon Simple Email Service (`notification.email.provider=ses`).
    - **AWS SNS:** Uses Amazon Simple Notification Service for SMS (`notification.sms.provider=sns`).
    - **Logging:** Fallback/Development provider that logs the token to the console.
- `PasswordChangeRequest` entity (`auth-data/src/main/java/com/akbo/auth/dao/entity/PasswordChangeRequest.java`)
  persists reset attempts with auditing enabled.
- `PasswordTools` (`auth-client/src/main/java/com/akbo/auth/util/PasswordTools.java`) handles AES encryption/decryption.
  The key is the `passwordResetLinkKey` bean (`Config`), derived from `spring.security.client.secret` /
  `spring.security.client.salt` (env: `ENCRYPT_SECRET` / `ENCRYPT_SALT`). It only protects reset-link tokens; JWTs are
  signed with the RSA key described in [JWT Token Generation](05_JWT_Token_Generation_v1.md#signing-key).

## Requesting a Reset Token

### Endpoint

`GET /public/user/{username}/reset-password`

### Behaviour

- Generates a new `PasswordChangeRequest` row with a random 18-character string.
- Encrypts the `{requestId}|{randomString}` pair using AES/CBC with a shared key, and encodes it as URL-safe Base64
  without padding. Keys in standard Base64, which versions up to `v0.7.0` sent, are still accepted.
- Sends the key through the active notification service. The `logging` provider writes it to the log instead.
- Returns `200 OK` with an empty body before the account is looked up; the steps above run in the background. Neither
  the answer nor its timing tells whether the account exists. A delivery that fails is logged and not reported to the
  caller. Nothing is stored for an unknown username.

### Example (development log extract)

```
INFO  PasswordServiceImpl - The encrypted key for password reset is: NsAq4th5PwXs2lVwQV9qgQ
```

## Submitting a New Password

### Endpoint

`POST /public/change-password/`

### Request Body

```json
{
  "requestKey": "NsAq4th5PwXs2lVwQV9qgQ",
  "newPassword": "NewSecureP@55word"
}
```

### Processing Steps

1. `PasswordServiceImpl` decrypts `requestKey` with the shared AES key.
2. It splits the payload into `requestId` and `randomString`.
3. `PasswordResetRequestRepository#findOneByIdAndRandomStringNotExpired` validates:
    - Token exists
    - Not expired
    - Not previously used (`passwordChanged` flag)
    - Created within `app.auth.password-reset-token-ttl` (env `APP_AUTH_PASSWORD_RESET_TOKEN_TTL`, default `PT15M`)
4. Login sessions of the account are expired in the session registry (`CredentialRevocation`).
5. In one transaction: the token is consumed by a single conditional `UPDATE` that sets `passwordChanged = true`
   only where the id and random string match, the request is neither used nor expired, and it was created within the
   TTL. Unless exactly one row changed, the reset fails with `401` and nothing else changes, so of concurrent requests
   with the same key at most one succeeds. Then the user's password is encoded via the configured `PasswordEncoder`
   and saved, the account's other open requests are flagged `expired = true`, and every `oauth2_authorization` row of
   the account is deleted. Any failure rolls all of it back. The consuming update is a bulk update, so Envers records
   no revision for that flag change.
6. Login sessions are expired again, for any that signed in during the change.

The self-service `PUT /user/me/password` uses the same `CredentialRevocation`, so both flows revoke refresh tokens,
authorization codes and login sessions alike. Access tokens already issued stay valid until they expire.

### Responses

- `200 OK` with `{"message": "Password successfully changed."}`.
- `401 Unauthorized` with `ErrorDto` when the key cannot be decrypted, does not match a stored request, has already
  been used, or has expired.
- `400 Bad Request` when the new password does not meet the password policy.

## Data Model Notes

- `PasswordChangeRequest` tracks:
    - `user` reference
    - `randomString`, `expired`, `passwordChanged`, and `emailNotificationSent`
- Entities are Envers-audited, enabling traceability of reset actions.
- `User` passwords are always stored as hashes; raw passwords never persist.

## Operational Considerations

- **Delivery channel:** Enable a single provider by setting `notification.active-provider` to `logging`, `email`, or `sms`.
  - For `email`, configure the sub-provider via `notification.email.provider` (`smtp`, `ses`, or `sendgrid`).
  - For `sms`, configure the sub-provider via `notification.sms.provider` (currently only `sns`).
- **Reset Link:** The notification sends `{app.auth.password-reset.link-base-url}/{encryptedKey}`. See [Hosted Pages](#hosted-pages).
- **Slow delivery:** Requests wait in a queue of `spring.task.execution.pool.queue-capacity` (100). When it is full, a
  request is dropped and logged as an error. SMTP connections time out after 10 seconds
  (`spring.mail.properties.mail.smtp.*timeout`).
- **Token lifetime:** A token expires `app.auth.password-reset-token-ttl` after its request was created.
- **Security logging:** Logs include the encrypted token. Rotate logs or mask tokens before moving to production.
- **Rate limiting:** The reset request endpoint is throttled per client IP by `PublicEndpointRateLimitFilter`;
  behind a proxy, set `APP_AUTH_TRUSTED_PROXIES` (see the README).
- **Global error mapping:** Hook `UsernameNotFoundException` into a `404` response once public disclosure is acceptable
  (an undecryptable reset key already returns `401 Unauthorized`).

## Future Enhancements

- Wire notifications to send the `requestKey` via configured channels.
- Record the requesting IP and user agent in `PasswordChangeRequest` for audit trails.
- Provide localisation-ready email/SMS templates referencing the reset URL.

# 7. Security Considerations

## Data Encryption

Describe how passwords and sensitive data will be encrypted.

## Token Storage

Explain where and how JWT tokens will be stored (e.g., in cookies, local storage).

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
  `app.auth.mfa.encryption-key` before it is stored. A database dump alone does not reveal it.
- The key is Base64 of 32 random bytes (`openssl rand -base64 32`). Outside the `dev` and `test`
  profiles the service does not start without it. A key that is set but invalid fails startup in every
  profile, so a placeholder is never silently replaced by the publicly known development key that the
  `dev` and `test` profiles use when no key is set.
- Changing or losing the key makes stored secrets unreadable; affected users need an operator reset
  (`local-user mfa-reset`). Back the key up with the database.
- Recovery codes are stored as SHA-256 hashes. They carry 50 random bits each, so a fast hash is
  enough; a used code keeps its row with `used_at` set.

### Enforcement

- Every way a password signs in asks for a code when the account has MFA: the password grant
  (`mfa_code` parameter, errors `mfa_required` and `invalid_mfa_code`), the hosted `/login` form (second
  step at `/login/mfa`, pending for 5 minutes, session id rotated when it completes) and social login
  linked to the account (the same second step). HTTP Basic credentials of an MFA account are refused.
- Wrong codes count toward the account lockout. For an MFA account only a completed sign-in resets the
  failure count, so the password step alone cannot be used to clear it. `POST /login/mfa` is rate
  limited per client IP.
- Setting up, turning off and regenerating codes need the current password; turning off and
  regenerating also need a valid code.
- Enabling MFA revokes the account's refresh tokens, stored authorizations and hosted-login sessions,
  so a session an attacker may already hold does not survive. The web app signs the user out after the
  recovery codes are saved.

### Known limitations

- Access tokens already issued stay valid until they expire (default one hour) after MFA is enabled or
  reset; only refresh tokens and sessions are revoked.
- The social-login second step is covered by unit tests only, not by an end-to-end test against a
  provider.
- `local-user mfa-reset` cannot end hosted-login sessions of the running service; they end on their
  own or when the service restarts.

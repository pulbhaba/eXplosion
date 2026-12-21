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
  `app.auth.mfa.encryption-key` before it is stored. A database dump alone does not reveal it. The
  account id is the additional authenticated data, so a stored secret only decrypts for its own
  account and cannot be copied to another row.
- The key is Base64 of 32 random bytes (`openssl rand -base64 32`). Outside the `dev` and `test`
  profiles the service does not start without it. A key that is set but invalid fails startup in every
  profile, so a placeholder is never silently replaced by the publicly known development key that the
  `dev` and `test` profiles use when no key is set.
- Changing or losing the key makes stored secrets unreadable; affected users need an administrator reset
  (`DELETE /admin/users/{username}/mfa`, or `local-user mfa-reset` when no administrator can sign in). Back the
  key up with the database.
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

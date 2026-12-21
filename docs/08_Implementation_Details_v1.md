# 8. Implementation Details

## Database Schema

Albedo Auth uses MySQL as its primary data store. The schema consists of core tables for user management and standard tables required by Spring Authorization Server. Flyway creates and changes it through the versioned scripts in `auth-api/src/main/resources/db/migration`; see [Database Migrations](13_Database_Migrations_v1.md).

### Core Tables

#### `users`
Stores user profile information.
- `id` (BIGINT, PK): Primary key, generated via sequence.
- `username` (VARCHAR, Unique): Unique username for the user.
- `password` (VARCHAR): BCrypt encoded password.
- `email_address` (VARCHAR): User's email address.
- `first_name` (VARCHAR): User's first name.
- `last_name` (VARCHAR): User's last name.
- `display_name` (VARCHAR(200), nullable): Optional pen name, issued as the access token's `name` claim. The
  application allows 50 Unicode code points; the column is wider so the value also fits databases that count UTF-16
  units. The MySQL schema must use `utf8mb4` so names outside the Basic Multilingual Plane (emoji) can be stored.
  Nullable (also `display_name` and `display_name_mod` on the `users_aud` audit table); accounts created before the
  pen name feature have no display name.
- `phone_number` (VARCHAR): User's phone number.
- `enabled` (BIT): Account status.
- `account_non_expired` (BIT): Whether the account has expired.
- `account_non_locked` (BIT): Whether the account is locked.
- `credentials_non_expired` (BIT): Whether the credentials have expired.
- `created_time` (DATETIME): Timestamp when the user was created.
- `last_updated_time` (DATETIME): Timestamp of the last update.
- `created_by` (VARCHAR): User who created the record.
- `last_updated_by` (VARCHAR): User who last updated the record.

#### `roles`
Stores the available roles in the system (e.g., `ROLE_USER`, `ROLE_ADMIN`).
- `role` (VARCHAR, PK): The role name.

#### `user_roles`
Join table mapping users to their roles.
- `user_id` (BIGINT, FK): Reference to `users.id`.
- `role` (VARCHAR, FK): Reference to `roles.role`.

#### `password_change_request`
Tracks password reset requests.
- `id` (BIGINT, PK): Primary key.
- `user_id` (BIGINT, FK): Reference to `users.id`.
- `random_string` (VARCHAR): Verification string for the reset request.
- `expired` (BIT): Whether the request has expired.
- `password_changed` (BIT): Whether the password was successfully changed.
- `email_notification_sent` (DATETIME): When the notification was sent.

#### `user_mfa`
Two-step sign-in state, one row per account that has started or finished setup. Not audited.
- `user_id` (BIGINT, PK, FK): Reference to `users.id`, deleted with the account.
- `secret` (VARCHAR): Active TOTP secret, AES-256-GCM encrypted with the account id as additional
  authenticated data (Base64 of IV and ciphertext).
- `pending_secret` (VARCHAR): Secret of a setup that has not been confirmed yet, encrypted the same way.
- `enabled` (BIT) and `enabled_at` (DATETIME(6)): Whether MFA is on and since when.
- `last_used_step` (BIGINT): TOTP time step of the last accepted code (replay protection).

#### `user_mfa_recovery_codes`
Single-use recovery codes. Not audited.
- `id` (BIGINT, PK): Primary key.
- `user_id` (BIGINT, FK): Reference to `users.id`, deleted with the account.
- `code_hash` (VARCHAR(64)): HMAC-SHA256 (hex) of the account id and the normalised code, keyed with
  a key derived from the MFA encryption key.
- `used_at` (DATETIME(6)): When the code was used; empty while it is unused.

### OAuth2 Tables
The system also includes standard tables for Spring Authorization Server:
- `oauth2_authorization`: Stores authorization grants.
- `oauth2_authorization_consent`: Stores user consent.
- `oauth2_registered_client`: Stores registered OAuth2 clients.

## API Documentation

### Public Endpoints (`/public/**`)
No authentication required.

#### 1. User Registration
- **URL:** `POST /public/user/register`
- **Request Body:** `UserDto` (JSON)
- **Response:** `UserDto` (JSON)
- **Description:** Creates a new user in the system.

#### 2. Request Password Reset
- **URL:** `GET /public/user/{username}/reset-password`
- **Response:** Empty (200 OK)
- **Description:** Generates a password reset token and sends it via the configured notification channel.

#### 3. Change Password
- **URL:** `POST /public/change-password/`
- **Request Body:** `PasswordChangeDto` (JSON)
- **Response:** Success message (JSON)
- **Description:** Completes the password reset process using the encrypted request key.

### User Endpoints (`/user/**`)
Requires a bearer access token of a user account. HTTP Basic credentials and the login session are not accepted.

#### 1. Get User Profile
- **URL:** `GET /user/{username}`
- **Response:** `UserDto` (JSON, without the password)
- **Description:** Retrieves the account record. Allowed for the account itself or a `ROLE_ADMIN`; other callers
  receive `403`.

#### 2. Own account
- **URL:** `GET /user/me`, `PATCH /user/me`, `PUT /user/me/password`
- **Response:** `AccountDto` (JSON) for `GET` and `PATCH`; `204 No Content` for the password change
- **Description:** Self-service profile (display name, first and last name, email address) and password change.
  See `04_Roles_and_Permissions_v1.md#account-self-service`.

#### 3. Two-step sign-in (MFA)
- **URL:** `GET /user/me/mfa`, `POST /user/me/mfa/setup`, `POST /user/me/mfa/enable`,
  `POST /user/me/mfa/disable`, `POST /user/me/mfa/recovery-codes`
- **Description:** Status, setup (`{currentPassword}` returns the secret and an `otpauth://` URI),
  confirmation (`{code}` returns 10 recovery codes and revokes refresh tokens and sessions), turning it
  off (`{currentPassword, code}`) and new recovery codes (`{currentPassword, code}`). Wrong current
  password `403`, wrong code `400`, wrong state `409`. The README lists every field.
- **Implementation:** `MfaController` and `MfaAccountService` check the password and account state;
  `mfa/MfaService` (`MfaServiceImpl`) owns the TOTP and recovery code logic (`Totp`, `Base32`,
  `RecoveryCodes`, `MfaSecretCipher`) and locks the `user_mfa` row while it checks a code.
- **Sign-in:** `OAuth2PasswordAuthenticationProvider` asks for `mfa_code` on the password grant;
  `security/mfa` holds the hosted-login second step (`MfaEnforcingAuthenticationProvider`,
  `MfaLoginFailureHandler`, `MfaLoginFilter`, `MfaLoginPage`, `PendingMfaLogin`) and
  `MfaSocialLoginSuccessHandler` for social login. See `07_Security_Considerations_v1.md`.

Role-request and admin endpoints are described in `04_Roles_and_Permissions_v1.md`.

### OAuth2 Endpoints
See `05_JWT_Token_Generation_v1.md` for details.

## Error Handling

Albedo Auth uses a centralized error handling mechanism via `GlobalExceptionHandler`. Errors are returned in a standard format:

### Error Response Format (`ErrorDto`)
```json
{
  "message": "Error message description",
  "statusCode": 401,
  "data": {
    "error": "Detailed error message"
  }
}
```

### Standard Error Codes
- `400 Bad Request`: Invalid request data or missing parameters.
- `401 Unauthorized`: Authentication failed or token expired.
- `403 Forbidden`: Authenticated user lacks sufficient permissions.
- `404 Not Found`: Requested resource (user, etc.) does not exist.
- `500 Internal Server Error`: Unexpected server error.

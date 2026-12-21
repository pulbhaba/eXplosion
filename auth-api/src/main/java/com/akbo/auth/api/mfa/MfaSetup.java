package com.akbo.auth.api.mfa;

/**
 * Started MFA setup: the new TOTP secret for manual entry and the {@code otpauth://} URI for a QR
 * code. Shown to the account owner once.
 *
 * @param secret the secret, Base32 without padding
 * @param otpauthUri the key URI understood by authenticator apps
 */
public record MfaSetup(String secret, String otpauthUri) {}

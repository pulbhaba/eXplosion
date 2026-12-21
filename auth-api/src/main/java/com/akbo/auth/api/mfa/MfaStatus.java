package com.akbo.auth.api.mfa;

import java.time.Instant;

/**
 * MFA state of an account.
 *
 * @param enabled whether sign-in requires a second factor
 * @param enabledAt when MFA was enabled, {@code null} when it is not
 * @param recoveryCodesRemaining unused recovery codes, {@code 0} when MFA is not enabled
 */
public record MfaStatus(boolean enabled, Instant enabledAt, int recoveryCodesRemaining) {}

package com.akbo.auth.api.mfa;

import java.util.List;

/**
 * TOTP multi-factor authentication of local accounts.
 *
 * <p>Every method that takes a username throws {@link com.akbo.auth.exception.NotFoundException}
 * for an unknown account, except {@link #isEnabled} and {@link #verify}, which return {@code
 * false}. Codes are a 6-digit TOTP code (spaces ignored) or, where stated, a recovery code (case,
 * spaces and hyphens ignored).
 */
public interface MfaService {

    /** Whether the account has MFA enabled; {@code false} for an unknown account. */
    boolean isEnabled(String username);

    /** MFA state of the account. */
    MfaStatus status(String username);

    /**
     * Starts a setup: stores a new pending secret, replacing an older pending one.
     *
     * @throws com.akbo.auth.exception.ConflictException when MFA is already enabled
     */
    MfaSetup startSetup(String username);

    /**
     * Enables MFA after checking a TOTP code against the pending secret, and returns 10 new
     * recovery codes. Does not revoke sessions or tokens; the caller does.
     *
     * @throws com.akbo.auth.exception.BadRequestException when the code is wrong
     * @throws com.akbo.auth.exception.ConflictException when no setup is pending or MFA is already
     *     enabled
     */
    List<String> enable(String username, String code);

    /**
     * Disables MFA after checking a TOTP or recovery code; deletes the secret and every recovery
     * code.
     *
     * @throws com.akbo.auth.exception.BadRequestException when the code is wrong
     * @throws com.akbo.auth.exception.ConflictException when MFA is not enabled
     */
    void disable(String username, String code);

    /**
     * Replaces every recovery code with 10 new ones after checking a TOTP code (recovery codes are
     * not accepted).
     *
     * @throws com.akbo.auth.exception.BadRequestException when the code is wrong
     * @throws com.akbo.auth.exception.ConflictException when MFA is not enabled
     */
    List<String> regenerateRecoveryCodes(String username, String totpCode);

    /**
     * Sign-in check: accepts a TOTP code not used before or an unused recovery code, which is then
     * consumed. Returns {@code false} for an unknown account, an account without MFA or a wrong
     * code; never throws for a wrong code.
     */
    boolean verify(String username, String code);

    /**
     * Removes MFA from the account entirely (administrator recovery): the secret, a pending setup
     * and every recovery code. Does nothing without MFA.
     *
     * @return whether the account had MFA enabled or a setup pending
     */
    boolean reset(String username);
}

package com.akbo.auth.api.service;

import com.akbo.auth.dto.MfaCodeRequestDto;
import com.akbo.auth.dto.MfaPasswordCodeRequestDto;
import com.akbo.auth.dto.MfaRecoveryCodesDto;
import com.akbo.auth.dto.MfaSetupDto;
import com.akbo.auth.dto.MfaSetupRequestDto;
import com.akbo.auth.dto.MfaStatusDto;

/**
 * Self-service two-factor authentication of the signed-in account. Operations that take the current
 * password check it before the code, the same way as the password change: a wrong password is
 * {@code 403} and counts toward the sign-in lockout.
 */
public interface MfaAccountService {

    MfaStatusDto status(String username);

    /** Starts a setup with a new pending secret; {@code 409} when MFA is already enabled. */
    MfaSetupDto startSetup(String username, MfaSetupRequestDto request);

    /**
     * Enables MFA with a code from the pending secret, then revokes every refresh token, stored
     * authorization and login session of the account. A wrong code revokes nothing.
     */
    MfaRecoveryCodesDto enable(String username, MfaCodeRequestDto request);

    /** Disables MFA with a TOTP or recovery code. */
    void disable(String username, MfaPasswordCodeRequestDto request);

    /** Replaces every recovery code after checking a TOTP code. */
    MfaRecoveryCodesDto regenerateRecoveryCodes(String username, MfaPasswordCodeRequestDto request);
}

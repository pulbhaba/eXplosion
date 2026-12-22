package com.akbo.auth.api.service;

/**
 * Proves that an account's owner controls its email address: a single-use, expiring link is sent to
 * the address, and opening it marks the address verified. See
 * docs/07_Security_Considerations_v1.md, "Email verification".
 */
public interface EmailVerificationService {

    /**
     * Sends a new verification link to the account's current email address. Links sent earlier and
     * not used yet stop working.
     *
     * @throws com.akbo.auth.exception.ConflictException the account has no address, or it is
     *     already verified
     * @throws com.akbo.auth.exception.TooManyRequestsException a link was sent less than the resend
     *     interval ago
     */
    void requestVerification(String username);

    /**
     * Marks the address verified for the link's token. The token must be unused, unexpired, and the
     * account must still have the address the link was sent to.
     *
     * @throws com.akbo.auth.exception.BadRequestException with a message that tells an unknown,
     *     used or expired link, or a changed address, apart
     */
    void verify(String token);
}

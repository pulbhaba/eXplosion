package com.akbo.auth.api.security.mfa;

import org.springframework.security.core.Authentication;

import java.io.Serial;
import java.io.Serializable;
import java.time.Duration;
import java.time.Instant;

/**
 * A sign-in waiting for its second step, kept in the HTTP session. The session is not authenticated
 * while it holds one.
 *
 * @param username the account
 * @param authentication what to establish once the code is right
 * @param createdAt when the first step succeeded
 * @param credentialsFingerprint fingerprint of the account's stored password at that time; a
 *     password change or reset in the meantime ends the pending sign-in
 */
public record PendingMfaLogin(
        String username,
        Authentication authentication,
        Instant createdAt,
        String credentialsFingerprint)
        implements Serializable {

    @Serial private static final long serialVersionUID = 1L;

    /** Session attribute that holds the pending sign-in. */
    public static final String SESSION_ATTRIBUTE = PendingMfaLogin.class.getName();

    /** How long the second step may take. */
    public static final Duration TIME_TO_LIVE = Duration.ofMinutes(5);

    public boolean isExpired(final Instant now) {
        return !now.isBefore(createdAt.plus(TIME_TO_LIVE));
    }
}

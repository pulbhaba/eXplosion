package com.akbo.auth.api.security.mfa;

import com.akbo.auth.api.mfa.MfaService;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authentication.event.AuthenticationFailureBadCredentialsEvent;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;

/**
 * The second sign-in step shared by every way a user signs in. A wrong code is published as a bad
 * credentials failure for the account, so it counts toward the same lockout as a wrong password; a
 * right one is published as an {@link MfaAuthenticationSuccessEvent}, which ends the failure count.
 */
@Component
public class MfaCodeVerifier {

    private final MfaService mfaService;
    private final ApplicationEventPublisher eventPublisher;

    public MfaCodeVerifier(
            final MfaService mfaService, final ApplicationEventPublisher eventPublisher) {
        this.mfaService = mfaService;
        this.eventPublisher = eventPublisher;
    }

    /** Whether the account must pass the second step to sign in. */
    public boolean isRequired(final String username) {
        return username != null && mfaService.isEnabled(username);
    }

    /**
     * Checks a TOTP or recovery code for the account of {@code authentication}, which already
     * passed the first step, and records the attempt.
     */
    public boolean verify(final Authentication authentication, final String code) {
        final String username = authentication.getName();
        if (code != null && !code.isBlank() && mfaService.verify(username, code)) {
            eventPublisher.publishEvent(new MfaAuthenticationSuccessEvent(authentication));
            return true;
        }
        recordFailure(username);
        return false;
    }

    /**
     * Records a wrong code for {@code username} as a failed sign-in, so it counts toward the
     * account lockout. Also used by the self-service calls that take a code.
     */
    public void recordFailure(final String username) {
        eventPublisher.publishEvent(
                new AuthenticationFailureBadCredentialsEvent(
                        UsernamePasswordAuthenticationToken.unauthenticated(username, null),
                        new BadCredentialsException("Invalid two-factor authentication code")));
    }
}

package com.akbo.auth.api.security.mfa;

import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.security.core.Authentication;

/**
 * An account with MFA passed the second sign-in step. Only this event, not the password step on its
 * own, ends the account's failed sign-in count.
 */
public class MfaAuthenticationSuccessEvent extends AuthenticationSuccessEvent {

    public MfaAuthenticationSuccessEvent(final Authentication authentication) {
        super(authentication);
    }
}

package com.akbo.auth.api.security.mfa;

import org.springframework.security.authentication.event.AuthenticationFailureBadCredentialsEvent;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;

/**
 * A wrong or missing second-step code. A bad credentials failure, so it counts toward the account
 * lockout like a wrong password; its own type lets the metrics tell it from a wrong password.
 */
public class MfaAuthenticationFailureEvent extends AuthenticationFailureBadCredentialsEvent {

    public MfaAuthenticationFailureEvent(
            final Authentication authentication, final AuthenticationException exception) {
        super(authentication, exception);
    }
}

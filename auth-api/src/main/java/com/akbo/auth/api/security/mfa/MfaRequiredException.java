package com.akbo.auth.api.security.mfa;

import org.springframework.security.authentication.AccountStatusException;
import org.springframework.security.core.Authentication;

/**
 * The password was right but the account has MFA, so the sign-in is not complete. An account status
 * exception, so the provider manager stops at once instead of asking another provider.
 */
public class MfaRequiredException extends AccountStatusException {

    private final transient Authentication authentication;

    public MfaRequiredException(final Authentication authentication) {
        super("Two-factor authentication is required");
        this.authentication = authentication;
    }

    /** The authentication to establish once the second step succeeds; credentials erased. */
    public Authentication getAuthentication() {
        return authentication;
    }
}

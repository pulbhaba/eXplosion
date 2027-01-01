package com.akbo.auth.api.security.mfa;

import com.akbo.auth.api.security.FactorAuthorities;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.CredentialsContainer;

/**
 * Wraps the username and password provider of the hosted login chain. For an account with MFA a
 * right password does not authenticate: it ends in {@link MfaRequiredException}, which form login
 * turns into the second step and HTTP Basic turns into a refusal.
 */
public class MfaEnforcingAuthenticationProvider implements AuthenticationProvider {

    private final AuthenticationProvider delegate;
    private final MfaCodeVerifier mfaCodeVerifier;

    public MfaEnforcingAuthenticationProvider(
            final AuthenticationProvider delegate, final MfaCodeVerifier mfaCodeVerifier) {
        this.delegate = delegate;
        this.mfaCodeVerifier = mfaCodeVerifier;
    }

    @Override
    public Authentication authenticate(final Authentication authentication)
            throws AuthenticationException {
        final Authentication result =
                FactorAuthorities.remove(delegate.authenticate(authentication));
        if (result != null && mfaCodeVerifier.isRequired(result.getName())) {
            // The provider manager erases credentials only from a successful result
            if (result instanceof CredentialsContainer container) {
                container.eraseCredentials();
            }
            throw new MfaRequiredException(result);
        }
        return result;
    }

    @Override
    public boolean supports(final Class<?> authentication) {
        return delegate.supports(authentication);
    }
}

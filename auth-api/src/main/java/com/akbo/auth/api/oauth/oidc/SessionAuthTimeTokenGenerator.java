package com.akbo.auth.api.oauth.oidc;

import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.session.SessionInformation;
import org.springframework.security.oauth2.core.OAuth2Token;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator;

import java.util.List;

/**
 * Keeps {@code auth_time} of ID tokens the last use of the login session. The framework's generator
 * reads it from a {@code FACTOR_*} authority of the principal and fails without one. Sessions and
 * authorizations stored by releases on Spring Boot 3 never have one, and {@link
 * com.akbo.auth.api.security.FactorAuthorities} removes it from new ones.
 */
public final class SessionAuthTimeTokenGenerator<T extends OAuth2Token>
        implements OAuth2TokenGenerator<T> {

    private final OAuth2TokenGenerator<T> delegate;

    public SessionAuthTimeTokenGenerator(final OAuth2TokenGenerator<T> delegate) {
        this.delegate = delegate;
    }

    @Override
    public T generate(final OAuth2TokenContext context) {
        // Present only for the ID token of a login session
        final SessionInformation session = context.get(SessionInformation.class);
        if (session == null) {
            return delegate.generate(context);
        }
        final Authentication principal =
                UsernamePasswordAuthenticationToken.authenticated(
                        context.<Authentication>getPrincipal().getName(),
                        null,
                        List.of(
                                FactorGrantedAuthority.withAuthority(
                                                FactorGrantedAuthority.PASSWORD_AUTHORITY)
                                        .issuedAt(session.getLastRequest().toInstant())
                                        .build()));
        return delegate.generate(new SessionContext(context, principal));
    }

    private record SessionContext(OAuth2TokenContext context, Authentication principal)
            implements OAuth2TokenContext {

        @Override
        @SuppressWarnings("unchecked")
        public <A extends Authentication> A getPrincipal() {
            return (A) principal;
        }

        @Override
        public <V> V get(final Object key) {
            return context.get(key);
        }

        @Override
        public boolean hasKey(final Object key) {
            return context.hasKey(key);
        }
    }
}

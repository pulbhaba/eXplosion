package com.akbo.auth.api.oauth.publicclient;

import org.springframework.security.crypto.keygen.Base64StringKeyGenerator;
import org.springframework.security.crypto.keygen.StringKeyGenerator;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator;

import java.time.Instant;
import java.util.Base64;

/**
 * Refresh token generator that, unlike the framework's {@code OAuth2RefreshTokenGenerator}, also
 * issues refresh tokens to public clients on the authorization-code grant. Safe only because the
 * public clients rotate refresh tokens and require PKCE.
 */
public class PublicClientRefreshTokenGenerator implements OAuth2TokenGenerator<OAuth2RefreshToken> {

    private final StringKeyGenerator tokenValueGenerator =
            new Base64StringKeyGenerator(Base64.getUrlEncoder().withoutPadding(), 96);

    @Override
    public OAuth2RefreshToken generate(final OAuth2TokenContext context) {
        if (!OAuth2TokenType.REFRESH_TOKEN.equals(context.getTokenType())) {
            return null;
        }
        final Instant issuedAt = Instant.now();
        final Instant expiresAt =
                issuedAt.plus(
                        context.getRegisteredClient()
                                .getTokenSettings()
                                .getRefreshTokenTimeToLive());
        return new OAuth2RefreshToken(tokenValueGenerator.generateKey(), issuedAt, expiresAt);
    }
}

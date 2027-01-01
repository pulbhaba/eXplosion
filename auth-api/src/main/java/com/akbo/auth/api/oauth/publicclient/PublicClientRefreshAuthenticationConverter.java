package com.akbo.auth.api.oauth.publicclient;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.web.authentication.AuthenticationConverter;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.util.StringUtils;

import java.util.Map;

/**
 * Identifies a public (no secret) client on the two requests Spring Authorization Server does not
 * authenticate it for: the {@code refresh_token} grant and token revocation. Possession of the
 * refresh token is the only credential, which is why the client must be registered as public and
 * refresh tokens rotate.
 *
 * <p>Requests that carry any client credential are left to the standard converters.
 */
public class PublicClientRefreshAuthenticationConverter implements AuthenticationConverter {

    private final RequestMatcher tokenEndpointMatcher;
    private final RequestMatcher revocationEndpointMatcher;

    public PublicClientRefreshAuthenticationConverter(
            final AuthorizationServerSettings authorizationServerSettings) {
        this.tokenEndpointMatcher =
                PathPatternRequestMatcher.withDefaults()
                        .matcher(HttpMethod.POST, authorizationServerSettings.getTokenEndpoint());
        this.revocationEndpointMatcher =
                PathPatternRequestMatcher.withDefaults()
                        .matcher(
                                HttpMethod.POST,
                                authorizationServerSettings.getTokenRevocationEndpoint());
    }

    @Override
    public Authentication convert(final HttpServletRequest request) {
        final boolean refreshGrant =
                tokenEndpointMatcher.matches(request)
                        && AuthorizationGrantType.REFRESH_TOKEN
                                .getValue()
                                .equals(request.getParameter(OAuth2ParameterNames.GRANT_TYPE));
        if (!refreshGrant && !revocationEndpointMatcher.matches(request)) {
            return null;
        }
        if (request.getHeader(HttpHeaders.AUTHORIZATION) != null
                || request.getParameter(OAuth2ParameterNames.CLIENT_SECRET) != null
                || request.getParameter(OAuth2ParameterNames.CLIENT_ASSERTION) != null) {
            return null;
        }

        final String[] clientIds = request.getParameterValues(OAuth2ParameterNames.CLIENT_ID);
        if (clientIds == null || clientIds.length != 1 || !StringUtils.hasText(clientIds[0])) {
            return null;
        }

        return new OAuth2ClientAuthenticationToken(
                clientIds[0], PublicClientRefreshAuthenticationProvider.METHOD, null, Map.of());
    }
}

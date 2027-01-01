package com.akbo.auth.api.security;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcLogoutAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.oidc.web.authentication.OidcLogoutAuthenticationSuccessHandler;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.security.web.authentication.logout.SecurityContextLogoutHandler;
import org.springframework.util.StringUtils;

import java.io.IOException;

/**
 * End-session for a deployment where {@code /} leads to an application, see {@link
 * DirectVisitFilter}. The framework sends a browser without a {@code post_logout_redirect_uri} to
 * {@code /}, which would start a new sign-in, possibly to another application. This one shows that
 * the person is signed out.
 */
public class SignedOutPageHandler implements AuthenticationSuccessHandler {

    private final AuthenticationSuccessHandler standard =
            new OidcLogoutAuthenticationSuccessHandler();
    private final SecurityContextLogoutHandler logout = new SecurityContextLogoutHandler();

    @Override
    public void onAuthenticationSuccess(
            final HttpServletRequest request,
            final HttpServletResponse response,
            final Authentication authentication)
            throws IOException, ServletException {
        if (!(authentication instanceof OidcLogoutAuthenticationToken endSession)
                || StringUtils.hasText(endSession.getPostLogoutRedirectUri())) {
            standard.onAuthenticationSuccess(request, response, authentication);
            return;
        }
        if (endSession.isPrincipalAuthenticated()) {
            logout.logout(request, response, (Authentication) endSession.getPrincipal());
        }
        response.sendRedirect(request.getContextPath() + DirectVisitFilter.SIGNED_OUT_URL);
    }
}

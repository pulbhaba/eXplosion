package com.akbo.auth.api.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.session.SessionInformation;
import org.springframework.security.core.session.SessionRegistry;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * Ends a hosted-login session that was expired in the {@link SessionRegistry}, for example by a
 * password change, before the authorization endpoint can use it. Spring Security's own {@code
 * ConcurrentSessionFilter} runs after the authorization endpoint in the authorization server's
 * filter chain, so it cannot stop a new authorization code being issued on such a session.
 *
 * <p>The registry reads the shared session store on every check, so a session expired on one
 * replica is refused here on any other. Invalidating the session deletes it from the store.
 */
public class ExpiredLoginSessionFilter extends OncePerRequestFilter {

    private final SessionRegistry sessionRegistry;
    private final String loginUrl;

    public ExpiredLoginSessionFilter(final SessionRegistry sessionRegistry, final String loginUrl) {
        this.sessionRegistry = sessionRegistry;
        this.loginUrl = loginUrl;
    }

    @Override
    protected void doFilterInternal(
            final HttpServletRequest request,
            final HttpServletResponse response,
            final FilterChain filterChain)
            throws ServletException, IOException {
        final HttpSession session = request.getSession(false);
        if (session != null) {
            final SessionInformation information =
                    sessionRegistry.getSessionInformation(session.getId());
            if (information != null && information.isExpired()) {
                sessionRegistry.removeSessionInformation(session.getId());
                session.invalidate();
                SecurityContextHolder.clearContext();
                response.sendRedirect(request.getContextPath() + loginUrl);
                return;
            }
        }
        filterChain.doFilter(request, response);
    }
}

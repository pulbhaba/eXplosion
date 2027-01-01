package com.akbo.auth.api.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.net.URI;

/**
 * Sends someone who opens this service directly, at {@code /} or {@code /login}, to the
 * application's own sign-in address. The application then starts a normal sign-in, which has
 * somewhere to return to. Without this, a direct visitor signs in and ends on {@code /}, where
 * there is no page.
 *
 * <p>An application that starts a sign-in comes back to {@code /login} with its request saved in
 * the session. A browser that blocks cookies loses that session, and would be sent to the
 * application again and again. So {@code /login} leaves for the application only once the browser
 * has sent a session cookie back, and otherwise shows the sign-in page.
 */
public class DirectVisitFilter extends OncePerRequestFilter {

    public static final String PROPERTY = "app.auth.application-sign-in-url";

    private static final String LOGIN_URL = "/login";

    /** Marks the one redirect that finds out whether the browser keeps the session cookie. */
    private static final String COOKIE_CHECK = "direct";

    private final String applicationSignInUrl;
    private final RequestCache requestCache = new HttpSessionRequestCache();

    public DirectVisitFilter(final String applicationSignInUrl) {
        this.applicationSignInUrl = requireWebAddress(applicationSignInUrl.trim());
    }

    @Override
    protected boolean shouldNotFilter(final HttpServletRequest request) {
        final String path = path(request);
        return !"GET".equals(request.getMethod()) || !("/".equals(path) || LOGIN_URL.equals(path));
    }

    @Override
    protected void doFilterInternal(
            final HttpServletRequest request,
            final HttpServletResponse response,
            final FilterChain filterChain)
            throws ServletException, IOException {
        if ("/".equals(path(request))) {
            response.sendRedirect(applicationSignInUrl);
            return;
        }
        // These show a message, which a redirect would lose
        if (request.getParameter("error") != null || request.getParameter("logout") != null) {
            filterChain.doFilter(request, response);
            return;
        }

        // The saved request stays in the session after the sign-in it was for, so for someone
        // signed in it is a finished one
        final boolean applicationWaiting =
                !isSignedIn() && requestCache.getRequest(request, response) != null;
        if (!applicationWaiting) {
            final HttpSession session = request.getSession(false);
            if (session != null && !session.isNew()) {
                response.sendRedirect(applicationSignInUrl);
                return;
            }
            if (request.getParameter(COOKIE_CHECK) == null) {
                request.getSession(true);
                response.sendRedirect(request.getContextPath() + LOGIN_URL + "?" + COOKIE_CHECK);
                return;
            }
        }
        filterChain.doFilter(request, response);
    }

    private static String path(final HttpServletRequest request) {
        return request.getRequestURI().substring(request.getContextPath().length());
    }

    private static boolean isSignedIn() {
        final Authentication authentication =
                SecurityContextHolder.getContext().getAuthentication();
        return authentication != null
                && authentication.isAuthenticated()
                && !(authentication instanceof AnonymousAuthenticationToken);
    }

    private static String requireWebAddress(final String value) {
        try {
            final URI uri = URI.create(value);
            if (uri.getHost() != null
                    && ("https".equalsIgnoreCase(uri.getScheme())
                            || "http".equalsIgnoreCase(uri.getScheme()))) {
                return value;
            }
        } catch (IllegalArgumentException e) {
            // Reported below, like any other value that is not a web address
        }
        throw new IllegalArgumentException(
                PROPERTY
                        + " must be the application's absolute http or https address, but is '"
                        + value
                        + "'");
    }
}

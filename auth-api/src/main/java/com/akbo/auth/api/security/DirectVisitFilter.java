package com.akbo.auth.api.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.savedrequest.DefaultSavedRequest;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * Sends someone who opens this service directly, at {@code /} or {@code /login}, to the
 * application's own sign-in address. The application then starts a normal sign-in, which has
 * somewhere to return to. Without this, a direct visitor signs in and ends on {@code /}, where
 * there is no page.
 *
 * <p>An application that starts a sign-in comes back to {@code /login} with its request saved in
 * the session. A browser that blocks cookies loses that session, and would be sent to the
 * application again and again. So {@code /login} leaves for the application only once the browser
 * has sent a session cookie back, and otherwise says that cookies are needed.
 *
 * <p>The sign-in form is shown only while a request waits. Without one, a sign-in would end on
 * {@code /}, and an application that forces a login would ask for the password a second time.
 */
public class DirectVisitFilter extends OncePerRequestFilter {

    public static final String PROPERTY = "app.auth.application-sign-in-url";

    static final String SIGNED_OUT_URL = "/login?logout";

    private static final String LOGIN_URL = "/login";

    /** Marks the one redirect that finds out whether the browser keeps the session cookie. */
    private static final String COOKIE_CHECK = "direct";

    /**
     * What this service can continue after a sign-in. Any other refused address is saved too, for
     * example a mistyped one, but leads to a 404.
     */
    private static final List<String> RESUMABLE = List.of("/oauth2/", "/actuator/");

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
        } else if (request.getParameter("logout") != null) {
            render(response, "Signed out", "You have been signed out.");
        } else if (isRequestWaiting(request, response)) {
            filterChain.doFilter(request, response);
        } else if (hasReturnedSession(request)) {
            response.sendRedirect(applicationSignInUrl);
        } else if (request.getParameter(COOKIE_CHECK) == null) {
            request.getSession(true);
            response.sendRedirect(request.getContextPath() + LOGIN_URL + "?" + COOKIE_CHECK);
        } else {
            render(
                    response,
                    "Cookies are needed",
                    "Allow cookies for this site in your browser, then sign in again.");
        }
    }

    private boolean isRequestWaiting(
            final HttpServletRequest request, final HttpServletResponse response) {
        // The saved request stays in the session after the sign-in it was for, so for someone
        // signed in it is a finished one
        return !isSignedIn()
                && requestCache.getRequest(request, response) instanceof DefaultSavedRequest saved
                && RESUMABLE.stream()
                        .map(path -> request.getContextPath() + path)
                        .anyMatch(saved.getRequestURI()::startsWith);
    }

    private static boolean hasReturnedSession(final HttpServletRequest request) {
        final HttpSession session = request.getSession(false);
        return session != null && !session.isNew();
    }

    private void render(
            final HttpServletResponse response, final String title, final String message)
            throws IOException {
        response.setContentType(MediaType.TEXT_HTML_VALUE);
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.getWriter()
                .write(
                        HostedPage.render(
                                title,
                                "<div class=\"login-form\">\n<h2>"
                                        + HostedPage.escape(title)
                                        + "</h2>\n<p>"
                                        + HostedPage.escape(message)
                                        + "</p>\n<a class=\"back\" href=\""
                                        + HostedPage.escape(applicationSignInUrl)
                                        + "\">Sign in</a>\n</div>\n"));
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

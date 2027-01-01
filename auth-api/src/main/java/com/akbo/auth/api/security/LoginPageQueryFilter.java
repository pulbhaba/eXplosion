package com.akbo.auth.api.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Set;

/**
 * Shows the sign-in page for {@code /login} with any query, for example {@code /login?expired}
 * after a second step that took too long. Spring Security's generated page answers only {@code
 * /login}, {@code /login?error} and {@code /login?logout}. Anything else would be refused, and the
 * refused request would replace the one that sign-in returns to.
 */
public class LoginPageQueryFilter extends OncePerRequestFilter {

    private static final Set<String> ANSWERED = Set.of("error", "logout");

    @Override
    protected boolean shouldNotFilter(final HttpServletRequest request) {
        return !"GET".equals(request.getMethod())
                || !(request.getContextPath() + "/login").equals(request.getRequestURI())
                || request.getQueryString() == null
                || ANSWERED.contains(request.getQueryString());
    }

    @Override
    protected void doFilterInternal(
            final HttpServletRequest request,
            final HttpServletResponse response,
            final FilterChain filterChain)
            throws ServletException, IOException {
        filterChain.doFilter(
                new HttpServletRequestWrapper(request) {
                    @Override
                    public String getQueryString() {
                        return null;
                    }
                },
                response);
    }
}

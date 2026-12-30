package com.akbo.auth.api.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.ContentCachingResponseWrapper;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * Adds "Forgot your password?" to Spring Security's generated sign-in page, which has no setting
 * for it. Replacing that page would also replace its CSRF field, messages and social sign-in links.
 * A page without a form passes through unchanged.
 */
public class LoginPageResetLinkFilter extends OncePerRequestFilter {

    private static final String FORM_END = "</form>";

    @Override
    protected boolean shouldNotFilter(final HttpServletRequest request) {
        return !"GET".equals(request.getMethod())
                || !(request.getContextPath() + "/login").equals(request.getRequestURI());
    }

    @Override
    protected void doFilterInternal(
            final HttpServletRequest request,
            final HttpServletResponse response,
            final FilterChain filterChain)
            throws ServletException, IOException {
        final ContentCachingResponseWrapper page = new ContentCachingResponseWrapper(response);
        filterChain.doFilter(request, page);

        final String html = new String(page.getContentAsByteArray(), StandardCharsets.UTF_8);
        // The first form is the one for the username and password
        final int end = html.indexOf(FORM_END);
        if (page.getStatus() == HttpServletResponse.SC_OK && end >= 0) {
            final String link =
                    "<p><a href=\""
                            + HostedPage.escape(request.getContextPath())
                            + "/password-reset\">Forgot your password?</a></p>\n";
            page.resetBuffer();
            page.getOutputStream()
                    .write(
                            (html.substring(0, end) + link + html.substring(end))
                                    .getBytes(StandardCharsets.UTF_8));
        }
        page.copyBodyToResponse();
    }
}

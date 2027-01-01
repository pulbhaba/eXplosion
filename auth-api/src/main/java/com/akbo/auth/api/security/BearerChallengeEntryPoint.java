package com.akbo.auth.api.security;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpServletResponseWrapper;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.server.resource.web.BearerTokenAuthenticationEntryPoint;
import org.springframework.security.web.AuthenticationEntryPoint;

import java.util.regex.Pattern;

/**
 * The framework's bearer challenge without its {@code resource_metadata} parameter. The parameter
 * points to the protected resource metadata, which this service does not publish.
 */
public final class BearerChallengeEntryPoint implements AuthenticationEntryPoint {

    private static final Pattern RESOURCE_METADATA =
            Pattern.compile(",? resource_metadata=\"[^\"]*\"");

    private final BearerTokenAuthenticationEntryPoint delegate =
            new BearerTokenAuthenticationEntryPoint();

    @Override
    public void commence(
            final HttpServletRequest request,
            final HttpServletResponse response,
            final AuthenticationException authException) {
        delegate.commence(
                request,
                new HttpServletResponseWrapper(response) {
                    @Override
                    public void addHeader(final String name, final String value) {
                        super.addHeader(name, RESOURCE_METADATA.matcher(value).replaceAll(""));
                    }
                },
                authException);
    }
}

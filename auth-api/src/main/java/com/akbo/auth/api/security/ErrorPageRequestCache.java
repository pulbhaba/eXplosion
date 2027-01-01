package com.akbo.auth.api.security;

import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.security.web.savedrequest.SavedRequest;

/**
 * Never saves the error page as the request that sign-in returns to. Tomcat 11 shows the error page
 * of a failed {@code POST} as a {@code GET}. Saved, it would replace the waiting request, for
 * example after a sign-in form that was open for too long.
 */
public final class ErrorPageRequestCache implements RequestCache {

    private final RequestCache delegate;

    private ErrorPageRequestCache(final RequestCache delegate) {
        this.delegate = delegate;
    }

    /** Wraps the chain's own cache, which {@code HttpSecurity} has set up before. */
    public static AbstractHttpConfigurer<?, HttpSecurity> configurer() {
        return new Configurer();
    }

    @Override
    public void saveRequest(final HttpServletRequest request, final HttpServletResponse response) {
        if (request.getDispatcherType() != DispatcherType.ERROR) {
            delegate.saveRequest(request, response);
        }
    }

    @Override
    public SavedRequest getRequest(
            final HttpServletRequest request, final HttpServletResponse response) {
        return delegate.getRequest(request, response);
    }

    @Override
    public HttpServletRequest getMatchingRequest(
            final HttpServletRequest request, final HttpServletResponse response) {
        return delegate.getMatchingRequest(request, response);
    }

    @Override
    public void removeRequest(
            final HttpServletRequest request, final HttpServletResponse response) {
        delegate.removeRequest(request, response);
    }

    private static final class Configurer extends AbstractHttpConfigurer<Configurer, HttpSecurity> {

        @Override
        public void init(final HttpSecurity http) {
            http.setSharedObject(
                    RequestCache.class,
                    new ErrorPageRequestCache(http.getSharedObject(RequestCache.class)));
        }
    }
}

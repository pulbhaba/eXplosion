package com.akbo.auth.api.security.mfa;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;

import java.io.IOException;

/** Form login failure handler that sends a right password for an MFA account to the code form. */
public class MfaLoginFailureHandler implements AuthenticationFailureHandler {

    private final MfaLoginFilter mfaLoginFilter;
    private final AuthenticationFailureHandler delegate;

    public MfaLoginFailureHandler(
            final MfaLoginFilter mfaLoginFilter, final AuthenticationFailureHandler delegate) {
        this.mfaLoginFilter = mfaLoginFilter;
        this.delegate = delegate;
    }

    @Override
    public void onAuthenticationFailure(
            final HttpServletRequest request,
            final HttpServletResponse response,
            final AuthenticationException exception)
            throws IOException, ServletException {
        if (exception instanceof MfaRequiredException mfaRequired
                && mfaRequired.getAuthentication() != null) {
            mfaLoginFilter.startSecondStep(request, response, mfaRequired.getAuthentication());
            return;
        }
        delegate.onAuthenticationFailure(request, response, exception);
    }
}

package com.akbo.auth.api.security.mfa;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextHolderStrategy;
import org.springframework.security.core.session.SessionRegistry;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.security.web.context.SecurityContextRepository;

import java.io.IOException;

/**
 * Social login success handler. When the local account linked to the federated identity has MFA,
 * the social login is undone (security context and login session) and kept pending for the code
 * form, the same second step as the hosted form login.
 */
public class MfaSocialLoginSuccessHandler implements AuthenticationSuccessHandler {

    private final MfaCodeVerifier mfaCodeVerifier;
    private final MfaLoginFilter mfaLoginFilter;
    private final SessionRegistry sessionRegistry;
    private final SecurityContextRepository securityContextRepository;
    private final AuthenticationSuccessHandler delegate;
    private final SecurityContextHolderStrategy securityContextHolderStrategy =
            SecurityContextHolder.getContextHolderStrategy();

    public MfaSocialLoginSuccessHandler(
            final MfaCodeVerifier mfaCodeVerifier,
            final MfaLoginFilter mfaLoginFilter,
            final SessionRegistry sessionRegistry,
            final SecurityContextRepository securityContextRepository,
            final AuthenticationSuccessHandler delegate) {
        this.mfaCodeVerifier = mfaCodeVerifier;
        this.mfaLoginFilter = mfaLoginFilter;
        this.sessionRegistry = sessionRegistry;
        this.securityContextRepository = securityContextRepository;
        this.delegate = delegate;
    }

    @Override
    public void onAuthenticationSuccess(
            final HttpServletRequest request,
            final HttpServletResponse response,
            final Authentication authentication)
            throws IOException, ServletException {
        if (!mfaCodeVerifier.isRequired(authentication.getName())) {
            delegate.onAuthenticationSuccess(request, response, authentication);
            return;
        }
        final HttpSession session = request.getSession(false);
        if (session != null) {
            sessionRegistry.removeSessionInformation(session.getId());
        }
        final SecurityContext empty = securityContextHolderStrategy.createEmptyContext();
        securityContextHolderStrategy.setContext(empty);
        securityContextRepository.saveContext(empty, request, response);
        mfaLoginFilter.startSecondStep(request, response, authentication);
    }
}

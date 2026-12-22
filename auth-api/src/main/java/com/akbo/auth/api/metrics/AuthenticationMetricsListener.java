package com.akbo.auth.api.metrics;

import com.akbo.auth.api.metrics.AuthenticationMetrics.LoginResult;
import com.akbo.auth.api.metrics.AuthenticationMetrics.RevocationSource;
import com.akbo.auth.api.mfa.MfaService;
import com.akbo.auth.api.security.mfa.MfaAuthenticationFailureEvent;
import com.akbo.auth.api.security.mfa.MfaAuthenticationSuccessEvent;
import org.springframework.context.event.EventListener;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authentication.event.AbstractAuthenticationFailureEvent;
import org.springframework.security.authentication.event.AuthenticationFailureLockedEvent;
import org.springframework.security.authentication.event.AuthenticationFailureProviderNotFoundEvent;
import org.springframework.security.authentication.event.AuthenticationFailureServiceExceptionEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.authentication.OAuth2LoginAuthenticationToken;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AccessTokenAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenRevocationAuthenticationToken;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

/**
 * Turns the authentication events the provider managers and the second step publish into {@link
 * AuthenticationMetrics} counters.
 *
 * <p>The managers also publish an event for every client authentication and every bearer token they
 * check, so only these count as sign-ins: a username and password (form login, HTTP Basic, the
 * password grant) or a social login, for an account without MFA, and a passed second step for an
 * account with MFA. A password that is right for an account with MFA is not a sign-in yet: it
 * counts once the code is checked. A refused password counts as a failure, or as locked when the
 * account is locked; a refused code counts only as a failed second-step check.
 */
@Component
public class AuthenticationMetricsListener {

    private final AuthenticationMetrics metrics;
    private final MfaService mfaService;

    public AuthenticationMetricsListener(
            final AuthenticationMetrics metrics, final MfaService mfaService) {
        this.metrics = metrics;
        this.mfaService = mfaService;
    }

    @EventListener
    public void onSuccess(final AuthenticationSuccessEvent event) {
        final Authentication authentication = event.getAuthentication();
        if (event instanceof MfaAuthenticationSuccessEvent) {
            metrics.mfaVerification(true);
            metrics.login(LoginResult.SUCCESS);
        } else if (authentication instanceof OAuth2AccessTokenAuthenticationToken issued) {
            metrics.tokenIssued(
                    requestParameter(OAuth2ParameterNames.GRANT_TYPE),
                    issued.getRegisteredClient().getClientId());
        } else if (authentication instanceof OAuth2TokenRevocationAuthenticationToken) {
            metrics.tokensRevoked(RevocationSource.REVOCATION_ENDPOINT, 1);
        } else if (isAccountSignIn(authentication)
                && !mfaService.isEnabled(authentication.getName())) {
            metrics.login(LoginResult.SUCCESS);
        }
    }

    @EventListener
    public void onFailure(final AbstractAuthenticationFailureEvent event) {
        // Not refusals: a parent manager without a matching provider reports one next to the
        // child's own failure for the same attempt, and a service error is an outage
        if (event instanceof AuthenticationFailureProviderNotFoundEvent
                || event instanceof AuthenticationFailureServiceExceptionEvent) {
            return;
        }
        if (event instanceof MfaAuthenticationFailureEvent) {
            metrics.mfaVerification(false);
        } else if (isAccountSignIn(event.getAuthentication())) {
            metrics.login(
                    event instanceof AuthenticationFailureLockedEvent
                            ? LoginResult.LOCKED
                            : LoginResult.FAILURE);
        }
    }

    private static boolean isAccountSignIn(final Authentication authentication) {
        return authentication instanceof UsernamePasswordAuthenticationToken
                || authentication instanceof OAuth2LoginAuthenticationToken;
    }

    /** A parameter of the request being handled, or {@code null} outside a request. */
    private static String requestParameter(final String name) {
        final RequestAttributes attributes = RequestContextHolder.getRequestAttributes();
        if (attributes instanceof ServletRequestAttributes servlet) {
            return servlet.getRequest().getParameter(name);
        }
        return null;
    }
}

package com.akbo.auth.api.metrics;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import com.akbo.auth.api.mfa.MfaService;
import com.akbo.auth.api.security.mfa.MfaAuthenticationFailureEvent;
import com.akbo.auth.api.security.mfa.MfaAuthenticationSuccessEvent;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.InternalAuthenticationServiceException;
import org.springframework.security.authentication.LockedException;
import org.springframework.security.authentication.ProviderNotFoundException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authentication.event.AuthenticationFailureBadCredentialsEvent;
import org.springframework.security.authentication.event.AuthenticationFailureLockedEvent;
import org.springframework.security.authentication.event.AuthenticationFailureProviderNotFoundEvent;
import org.springframework.security.authentication.event.AuthenticationFailureServiceExceptionEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

import java.time.Instant;
import java.util.List;

class AuthenticationMetricsListenerTest {

    private final MfaService mfaService = mock(MfaService.class);
    private SimpleMeterRegistry registry;
    private AuthenticationMetricsListener listener;

    @BeforeEach
    void setUp() {
        registry = new SimpleMeterRegistry();
        listener =
                new AuthenticationMetricsListener(new AuthenticationMetrics(registry), mfaService);
    }

    @Test
    void countersExistAtZeroBeforeAnyEvent() {
        assertThat(logins("success"), is(0.0));
        assertThat(logins("failure"), is(0.0));
        assertThat(logins("locked"), is(0.0));
        assertThat(mfa("success"), is(0.0));
        assertThat(mfa("failure"), is(0.0));
    }

    @Test
    void passwordSuccess_withoutMfa_isASignIn() {
        listener.onSuccess(new AuthenticationSuccessEvent(account("alice")));

        assertThat(logins("success"), is(1.0));
    }

    @Test
    void passwordSuccess_withMfa_waitsForTheSecondStep() {
        when(mfaService.isEnabled("bob")).thenReturn(true);

        listener.onSuccess(new AuthenticationSuccessEvent(account("bob")));
        assertThat(logins("success"), is(0.0));

        listener.onSuccess(new MfaAuthenticationSuccessEvent(account("bob")));
        assertThat(logins("success"), is(1.0));
        assertThat(mfa("success"), is(1.0));
    }

    @Test
    void bearerTokenChecks_areNotSignIns() {
        Jwt jwt =
                Jwt.withTokenValue("token")
                        .header("alg", "RS256")
                        .subject("dave")
                        .issuedAt(Instant.now())
                        .expiresAt(Instant.now().plusSeconds(60))
                        .build();

        listener.onSuccess(
                new AuthenticationSuccessEvent(new JwtAuthenticationToken(jwt, List.of())));

        assertThat(logins("success"), is(0.0));
    }

    @Test
    void failures_areCountedByKind() {
        Authentication attempt = UsernamePasswordAuthenticationToken.unauthenticated("erin", "x");

        listener.onFailure(
                new AuthenticationFailureBadCredentialsEvent(
                        attempt, new BadCredentialsException("bad")));
        listener.onFailure(
                new AuthenticationFailureLockedEvent(attempt, new LockedException("locked")));
        listener.onFailure(
                new MfaAuthenticationFailureEvent(attempt, new BadCredentialsException("code")));

        assertThat(logins("failure"), is(1.0));
        assertThat(logins("locked"), is(1.0));
        assertThat(mfa("failure"), is(1.0));
    }

    @Test
    void providerNotFoundAndServiceErrors_areNotRefusals() {
        Authentication attempt = UsernamePasswordAuthenticationToken.unauthenticated("frank", "x");

        listener.onFailure(
                new AuthenticationFailureProviderNotFoundEvent(
                        attempt, new ProviderNotFoundException("none")));
        listener.onFailure(
                new AuthenticationFailureServiceExceptionEvent(
                        attempt, new InternalAuthenticationServiceException("down")));

        assertThat(logins("failure"), is(0.0));
    }

    @Test
    void unknownGrantType_isTaggedOther() {
        new AuthenticationMetrics(registry).tokenIssued("urn:attacker:" + Math.random(), "client");
        new AuthenticationMetrics(registry).tokenIssued(null, "client");

        Counter other =
                registry.find(AuthenticationMetrics.TOKENS_ISSUED)
                        .tag(AuthenticationMetrics.GRANT_TYPE, AuthenticationMetrics.OTHER)
                        .counter();
        assertThat(other.count(), is(2.0));
        assertThat(registry.find(AuthenticationMetrics.TOKENS_ISSUED).counters().size(), is(1));
    }

    private static Authentication account(final String username) {
        return UsernamePasswordAuthenticationToken.authenticated(username, null, List.of());
    }

    private double logins(final String result) {
        return registry.find(AuthenticationMetrics.LOGINS)
                .tag(AuthenticationMetrics.RESULT, result)
                .counter()
                .count();
    }

    private double mfa(final String result) {
        return registry.find(AuthenticationMetrics.MFA_VERIFICATIONS)
                .tag(AuthenticationMetrics.RESULT, result)
                .counter()
                .count();
    }
}

package com.akbo.auth.api.security.mfa;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import com.akbo.auth.api.mfa.MfaService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.security.core.session.SessionRegistry;
import org.springframework.security.core.session.SessionRegistryImpl;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextRepository;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

/** A social login of an account with MFA is undone and continues with the code form. */
class MfaSocialLoginSuccessHandlerTest {

    private final MfaService mfaService = mock(MfaService.class);
    private final AuthenticationSuccessHandler delegate = mock(AuthenticationSuccessHandler.class);
    private final SessionRegistry sessionRegistry = new SessionRegistryImpl();
    private final SecurityContextRepository repository = new HttpSessionSecurityContextRepository();
    private MfaSocialLoginSuccessHandler handler;
    private MockHttpServletRequest request;
    private MockHttpServletResponse response;
    private Authentication authentication;

    @BeforeEach
    void setUp() {
        MfaCodeVerifier verifier =
                new MfaCodeVerifier(mfaService, mock(ApplicationEventPublisher.class));
        Clock clock = Clock.fixed(Instant.parse("2026-12-21T10:00:00Z"), ZoneOffset.UTC);
        MfaLoginFilter filter =
                new MfaLoginFilter(
                        verifier,
                        mock(UserDetailsService.class),
                        sessionRegistry,
                        repository,
                        mock(ApplicationEventPublisher.class),
                        clock);
        handler =
                new MfaSocialLoginSuccessHandler(
                        verifier, filter, sessionRegistry, repository, delegate);

        // What the social login filter has done before it calls the success handler
        request = new MockHttpServletRequest("GET", "/login/oauth2/code/google");
        response = new MockHttpServletResponse();
        authentication = new TestingAuthenticationToken("alice@example.com", null, "ROLE_USER");
        sessionRegistry.registerNewSession(request.getSession(true).getId(), "alice@example.com");
        SecurityContextImpl context = new SecurityContextImpl(authentication);
        SecurityContextHolder.setContext(context);
        repository.saveContext(context, request, response);
    }

    @AfterEach
    void clearContext() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void accountWithMfa_isSentToTheCodeFormUnauthenticated() throws Exception {
        String socialSessionId = request.getSession().getId();
        when(mfaService.isEnabled("alice@example.com")).thenReturn(true);

        handler.onAuthenticationSuccess(request, response, authentication);

        assertThat(response.getRedirectedUrl()).isEqualTo("/login/mfa");
        verify(delegate, never()).onAuthenticationSuccess(any(), any(), any());
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
        assertThat(
                        request.getSession()
                                .getAttribute(
                                        HttpSessionSecurityContextRepository
                                                .SPRING_SECURITY_CONTEXT_KEY))
                .isNull();
        assertThat(sessionRegistry.getSessionInformation(socialSessionId)).isNull();
        assertThat(sessionRegistry.getAllPrincipals()).isEmpty();
        PendingMfaLogin pending =
                (PendingMfaLogin)
                        request.getSession().getAttribute(PendingMfaLogin.SESSION_ATTRIBUTE);
        assertThat(pending.username()).isEqualTo("alice@example.com");
        assertThat(pending.authentication()).isSameAs(authentication);
        assertThat(request.getSession().getId()).isNotEqualTo(socialSessionId);
    }

    @Test
    void accountWithoutMfa_continuesAsBefore() throws Exception {
        handler.onAuthenticationSuccess(request, response, authentication);

        verify(delegate).onAuthenticationSuccess(request, response, authentication);
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isSameAs(authentication);
        assertThat(request.getSession().getAttribute(PendingMfaLogin.SESSION_ATTRIBUTE)).isNull();
    }
}

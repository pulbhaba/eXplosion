package com.akbo.auth.api.security;

import static org.assertj.core.api.Assertions.assertThat;
import com.akbo.auth.api.security.mfa.PendingMfaLogin;
import com.akbo.auth.api.service.impl.FederatedIdentityOAuth2UserService;
import com.akbo.auth.dao.entity.User;
import com.akbo.auth.dao.entity.UserRole;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.LockedException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizationRequestRepository;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.web.WebAttributes;
import org.springframework.security.web.authentication.WebAuthenticationDetails;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.security.web.csrf.DefaultCsrfToken;
import org.springframework.security.web.csrf.HttpSessionCsrfTokenRepository;
import org.springframework.security.web.savedrequest.DefaultSavedRequest;
import org.springframework.session.FindByIndexNameSessionRepository;
import org.springframework.session.Session;
import org.springframework.session.jdbc.JdbcIndexedSessionRepository;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.TestPropertySource;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Every kind of object the hosted login keeps in the HTTP session survives the Spring Session JDBC
 * store: written by the application's repository, read back by a separate repository over the same
 * tables (another replica).
 */
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.MOCK,
        classes = com.akbo.auth.api.AuthApplication.class)
@TestPropertySource(locations = "classpath:application-test.properties")
@DirtiesContext
class SessionAttributesRoundTripTest {

    private static final String SAVED_REQUEST = "SPRING_SECURITY_SAVED_REQUEST";
    private static final String CSRF_TOKEN =
            HttpSessionCsrfTokenRepository.class.getName().concat(".CSRF_TOKEN");
    private static final String AUTHORIZATION_REQUEST =
            HttpSessionOAuth2AuthorizationRequestRepository.class.getName()
                    + ".AUTHORIZATION_REQUEST";
    private static final List<GrantedAuthority> USER_ROLE =
            List.of(new SimpleGrantedAuthority("ROLE_USER"));

    private FindByIndexNameSessionRepository<Session> repository;
    @Autowired JdbcTemplate jdbcTemplate;
    @Autowired PlatformTransactionManager transactionManager;

    @Autowired
    @SuppressWarnings("unchecked")
    void setRepository(final JdbcIndexedSessionRepository repository) {
        // The repository's session type is not public; its sessions are used as Session
        this.repository =
                (FindByIndexNameSessionRepository<Session>)
                        (FindByIndexNameSessionRepository<?>) repository;
    }

    @Test
    void formLoginState_roundTrips() {
        MockHttpServletRequest request = authorizationRequest();
        Authentication form =
                UsernamePasswordAuthenticationToken.authenticated(
                        new org.springframework.security.core.userdetails.User(
                                "roundtrip-form", "", USER_ROLE),
                        null,
                        USER_ROLE);
        ((UsernamePasswordAuthenticationToken) form)
                .setDetails(new WebAuthenticationDetails(request));
        SecurityContext context = new SecurityContextImpl(form);
        DefaultSavedRequest savedRequest = new DefaultSavedRequest(request);
        CsrfToken csrf = new DefaultCsrfToken("X-CSRF-TOKEN", "_csrf", "csrf-value");
        LockedException locked = new LockedException("User account is locked");

        Session stored =
                roundTrip(
                        Map.of(
                                HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY,
                                context,
                                SAVED_REQUEST,
                                savedRequest,
                                CSRF_TOKEN,
                                csrf,
                                WebAttributes.AUTHENTICATION_EXCEPTION,
                                locked));

        assertThat(
                        (SecurityContext)
                                stored.getAttribute(
                                        HttpSessionSecurityContextRepository
                                                .SPRING_SECURITY_CONTEXT_KEY))
                .isEqualTo(context);
        DefaultSavedRequest readRequest = stored.getAttribute(SAVED_REQUEST);
        assertThat(readRequest.getRedirectUrl()).isEqualTo(savedRequest.getRedirectUrl());
        assertThat(readRequest.getParameterMap()).containsKey("code_challenge");
        CsrfToken readCsrf = stored.getAttribute(CSRF_TOKEN);
        assertThat(readCsrf.getToken()).isEqualTo("csrf-value");
        assertThat(readCsrf.getParameterName()).isEqualTo("_csrf");
        LockedException readLocked = stored.getAttribute(WebAttributes.AUTHENTICATION_EXCEPTION);
        assertThat(readLocked).hasMessage("User account is locked");
        assertThat(repository.findByPrincipalName("roundtrip-form")).hasSize(1);
    }

    @Test
    void socialLoginState_roundTrips() {
        User account = new User();
        account.setUsername("roundtrip-social@example.com");
        account.setPassword("{argon2}must-not-be-stored");
        account.setAuthorities(Set.of(new UserRole(com.akbo.auth.dto.Role.ROLE_USER)));
        OAuth2User principal =
                FederatedIdentityOAuth2UserService.sessionPrincipal(
                        account,
                        Map.of(
                                "login",
                                "octocat",
                                "email",
                                "roundtrip-social@example.com",
                                "plan",
                                Map.of("name", "free")));
        OAuth2AuthenticationToken social =
                new OAuth2AuthenticationToken(principal, principal.getAuthorities(), "github");
        SecurityContext context = new SecurityContextImpl(social);
        OAuth2AuthorizationRequest authorizationRequest =
                OAuth2AuthorizationRequest.authorizationCode()
                        .authorizationUri("https://github.com/login/oauth/authorize")
                        .clientId("github-client")
                        .redirectUri("http://localhost/login/oauth2/code/github")
                        .scopes(Set.of("read:user", "user:email"))
                        .state("state-value")
                        .attributes(Map.of(OAuth2ParameterNames.REGISTRATION_ID, "github"))
                        .build();

        Session stored =
                roundTrip(
                        Map.of(
                                HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY,
                                context,
                                AUTHORIZATION_REQUEST,
                                authorizationRequest));

        SecurityContext readContext =
                stored.getAttribute(
                        HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY);
        assertThat(readContext).isEqualTo(context);
        OAuth2User readPrincipal = (OAuth2User) readContext.getAuthentication().getPrincipal();
        assertThat(readPrincipal.getName()).isEqualTo("roundtrip-social@example.com");
        assertThat(readPrincipal.getAuthorities())
                .extracting(GrantedAuthority::getAuthority)
                .containsExactly("ROLE_USER");
        // A plain OAuth2 user, not the account entity: the password hash is never stored
        assertThat(readPrincipal).isExactlyInstanceOf(DefaultOAuth2User.class);
        byte[] storedContext =
                jdbcTemplate.queryForObject(
                        "SELECT ATTRIBUTE_BYTES FROM SPRING_SESSION_ATTRIBUTES"
                                + " WHERE ATTRIBUTE_NAME = ? AND SESSION_PRIMARY_ID ="
                                + " (SELECT PRIMARY_ID FROM SPRING_SESSION WHERE SESSION_ID = ?)",
                        byte[].class,
                        HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY,
                        stored.getId());
        assertThat(new String(storedContext, StandardCharsets.ISO_8859_1))
                .doesNotContain("must-not-be-stored")
                .doesNotContain(User.class.getName());
        assertThat(
                        ((OAuth2AuthenticationToken) readContext.getAuthentication())
                                .getAuthorizedClientRegistrationId())
                .isEqualTo("github");
        OAuth2AuthorizationRequest readAuthorization = stored.getAttribute(AUTHORIZATION_REQUEST);
        assertThat(readAuthorization.getState()).isEqualTo("state-value");
        assertThat(readAuthorization.getRedirectUri())
                .isEqualTo("http://localhost/login/oauth2/code/github");
        assertThat(readAuthorization.getScopes())
                .containsExactlyInAnyOrder("read:user", "user:email");
        assertThat((String) readAuthorization.getAttribute(OAuth2ParameterNames.REGISTRATION_ID))
                .isEqualTo("github");
        assertThat(repository.findByPrincipalName("roundtrip-social@example.com")).hasSize(1);
    }

    @Test
    void pendingMfaLogins_roundTrip() {
        Authentication form =
                UsernamePasswordAuthenticationToken.authenticated(
                        new org.springframework.security.core.userdetails.User(
                                "roundtrip-mfa", "", USER_ROLE),
                        null,
                        USER_ROLE);
        OAuth2User principal =
                FederatedIdentityOAuth2UserService.sessionPrincipal(
                        accountNamed("roundtrip-mfa-social"), Map.of("id", 42));
        Authentication social =
                new OAuth2AuthenticationToken(principal, principal.getAuthorities(), "github");
        Instant now = Instant.parse("2026-12-23T10:15:30Z");
        PendingMfaLogin pendingForm = new PendingMfaLogin("roundtrip-mfa", form, now, "abc123");
        PendingMfaLogin pendingSocial =
                new PendingMfaLogin("roundtrip-mfa-social", social, now, null);

        Session storedForm = roundTrip(Map.of(PendingMfaLogin.SESSION_ATTRIBUTE, pendingForm));
        Session storedSocial = roundTrip(Map.of(PendingMfaLogin.SESSION_ATTRIBUTE, pendingSocial));

        assertThat((PendingMfaLogin) storedForm.getAttribute(PendingMfaLogin.SESSION_ATTRIBUTE))
                .isEqualTo(pendingForm);
        assertThat((PendingMfaLogin) storedSocial.getAttribute(PendingMfaLogin.SESSION_ATTRIBUTE))
                .isEqualTo(pendingSocial);
        // A pending sign-in is not a login session of the account
        assertThat(repository.findByPrincipalName("roundtrip-mfa")).isEmpty();
    }

    @Test
    void unreadableAttribute_isReadAsAbsent() {
        Session session = repository.createSession();
        session.setAttribute("kept", "value");
        session.setAttribute("broken", "value");
        repository.save(session);
        jdbcTemplate.update(
                "UPDATE SPRING_SESSION_ATTRIBUTES SET ATTRIBUTE_BYTES = ?"
                        + " WHERE ATTRIBUTE_NAME = 'broken' AND SESSION_PRIMARY_ID ="
                        + " (SELECT PRIMARY_ID FROM SPRING_SESSION WHERE SESSION_ID = ?)",
                new byte[] {1, 2, 3},
                session.getId());

        Session stored = repository.findById(session.getId());

        assertThat((Object) stored.getAttribute("broken")).isNull();
        assertThat((String) stored.getAttribute("kept")).isEqualTo("value");
    }

    /** Saves the attributes with the application's repository, reads them with another one. */
    private Session roundTrip(Map<String, Object> attributes) {
        Session session = repository.createSession();
        attributes.forEach(session::setAttribute);
        repository.save(session);
        Session stored =
                new JdbcIndexedSessionRepository(
                                jdbcTemplate, new TransactionTemplate(transactionManager))
                        .findById(session.getId());
        assertThat(stored).isNotNull();
        assertThat(stored.getAttributeNames()).containsAll(attributes.keySet());
        return stored;
    }

    private static User accountNamed(String username) {
        User account = new User();
        account.setUsername(username);
        account.setAuthorities(Set.of(new UserRole(com.akbo.auth.dto.Role.ROLE_USER)));
        return account;
    }

    private static MockHttpServletRequest authorizationRequest() {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/oauth2/authorize");
        request.setQueryString(
                "response_type=code&client_id=albedo-mobile&code_challenge=abc&state=xyz");
        request.setParameter("response_type", "code");
        request.setParameter("client_id", "albedo-mobile");
        request.setParameter("code_challenge", "abc");
        request.setParameter("state", "xyz");
        request.setRemoteAddr("10.0.0.1");
        return request;
    }
}

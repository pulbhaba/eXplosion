package com.akbo.auth.api.security.mfa;

import static com.akbo.auth.api.support.MockMvcSessionSupport.isLoginSessionOf;
import static com.akbo.auth.api.support.MockMvcSessionSupport.setStoredAttribute;
import static com.akbo.auth.api.support.MockMvcSessionSupport.storedAttribute;
import static com.akbo.auth.api.support.MockMvcSessionSupport.storedId;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.emptyOrNullString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.nullValue;
import static org.hamcrest.Matchers.startsWith;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import com.akbo.auth.api.mfa.MfaService;
import com.akbo.auth.api.mfa.MfaTestCodes;
import com.akbo.auth.api.service.UserService;
import com.akbo.auth.dao.entity.User;
import com.akbo.auth.dao.repository.UserRepository;
import com.akbo.auth.dto.Role;
import com.akbo.auth.dto.UserDto;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.core.session.SessionRegistry;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.session.jdbc.JdbcIndexedSessionRepository;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.convention.TestBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.springframework.web.util.UriComponentsBuilder;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

/** Every way a user signs in with a password enforces MFA for an account that has it. */
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.MOCK,
        classes = com.akbo.auth.api.AuthApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(locations = "classpath:application-test.properties")
@DirtiesContext
class MfaSignInIntegrationTest {

    private static final String PASSWORD = "AdminPassword1!";
    private static final String MOBILE_CLIENT = "albedo-mobile";
    private static final String MOBILE_REDIRECT = "org.akbo.albedo.novels:/oauth2redirect";
    private static final String VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private static final AtomicInteger ADDRESSES = new AtomicInteger();

    @Autowired MockMvc mockMvc;
    @Autowired UserService userService;
    @Autowired UserRepository userRepository;
    @Autowired MfaService mfaService;
    @Autowired SessionRegistry sessionRegistry;
    @Autowired JdbcIndexedSessionRepository sessionRepository;
    @Autowired ObjectMapper objectMapper;

    /** Stopped application clock, so the TOTP step cannot move while a test runs. */
    private static final Clock CLOCK = Clock.fixed(Instant.now(), ZoneOffset.UTC);

    @TestBean Clock clock;

    static Clock clock() {
        return CLOCK;
    }

    // --- Password grant ---

    @Test
    void passwordGrant_withoutMfa_isUnchangedAndIgnoresTheCode() throws Exception {
        String username = newUser();

        passwordGrant(username, PASSWORD, null)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.access_token", not(emptyOrNullString())));
        passwordGrant(username, PASSWORD, "123456")
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.access_token", not(emptyOrNullString())));
    }

    @Test
    void passwordGrant_withMfaAndNoCode_answersMfaRequired() throws Exception {
        Mfa mfa = enableMfa(newUser());

        passwordGrant(mfa.username(), PASSWORD, null)
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error", equalTo("mfa_required")))
                .andExpect(jsonPath("$.error_description", not(emptyOrNullString())));
        passwordGrant(mfa.username(), PASSWORD, "  ")
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error", equalTo("mfa_required")));
        assertThat(failedAttempts(mfa.username()), is(0));
    }

    @Test
    void passwordGrant_withMfaAndWrongPassword_failsLikeWithoutMfa() throws Exception {
        String plain = newUser();
        Mfa mfa = enableMfa(newUser());

        MvcResult withoutMfa = passwordGrant(plain, "wrong-password", null).andReturn();
        MvcResult withMfa = passwordGrant(mfa.username(), "wrong-password", null).andReturn();

        assertThat(withMfa.getResponse().getStatus(), is(withoutMfa.getResponse().getStatus()));
        assertThat(
                withMfa.getResponse().getContentAsString(),
                is(withoutMfa.getResponse().getContentAsString()));
        assertThat(withMfa.getResponse().getContentAsString(), not(containsString("mfa")));
    }

    @Test
    void passwordGrant_withWrongCode_answersInvalidMfaCodeAndCountsAFailure() throws Exception {
        Mfa mfa = enableMfa(newUser());

        passwordGrant(mfa.username(), PASSWORD, mfa.wrongCode())
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error", equalTo("invalid_mfa_code")));

        assertThat(failedAttempts(mfa.username()), is(1));
    }

    @Test
    void passwordGrant_withRightTotp_issuesTokensAndEndsTheFailureCount() throws Exception {
        Mfa mfa = enableMfa(newUser());
        passwordGrant(mfa.username(), PASSWORD, mfa.wrongCode()).andExpect(status().isBadRequest());
        // The password step alone does not end the count
        passwordGrant(mfa.username(), PASSWORD, null).andExpect(status().isBadRequest());
        assertThat(failedAttempts(mfa.username()), is(1));

        passwordGrant(mfa.username(), PASSWORD, mfa.nextCode())
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.access_token", not(emptyOrNullString())))
                .andExpect(jsonPath("$.refresh_token", not(emptyOrNullString())));

        assertThat(failedAttempts(mfa.username()), is(0));
    }

    @Test
    void passwordGrant_recoveryCodeWorksOnce() throws Exception {
        Mfa mfa = enableMfa(newUser());
        String recoveryCode = mfa.recoveryCodes().get(0);

        passwordGrant(mfa.username(), PASSWORD, recoveryCode).andExpect(status().isOk());
        passwordGrant(mfa.username(), PASSWORD, recoveryCode)
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error", equalTo("invalid_mfa_code")));
    }

    @Test
    void passwordGrant_lockoutAfterWrongCodes_refusesEvenARightCode() throws Exception {
        Mfa mfa = enableMfa(newUser());
        for (int i = 0; i < 5; i++) {
            passwordGrant(mfa.username(), PASSWORD, mfa.wrongCode())
                    .andExpect(status().isBadRequest());
        }

        MvcResult result = passwordGrant(mfa.username(), PASSWORD, mfa.nextCode()).andReturn();

        assertThat(result.getResponse().getStatus(), not(is(200)));
        assertThat(result.getResponse().getContentAsString(), not(containsString("access_token")));
        assertThat(
                userRepository.findByUsername(mfa.username()).orElseThrow().getAccountNonLocked(),
                is(false));
    }

    @Test
    void passwordGrant_invalidScope_isRefusedBeforeTheCodeIsChecked() throws Exception {
        Mfa mfa = enableMfa(newUser());
        String recoveryCode = mfa.recoveryCodes().get(2);

        passwordGrant(mfa.username(), PASSWORD, mfa.nextCode(), "read not-registered")
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error", equalTo("invalid_scope")));
        passwordGrant(mfa.username(), PASSWORD, recoveryCode, "not-registered")
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error", equalTo("invalid_scope")));
        assertThat(failedAttempts(mfa.username()), is(0));

        // Neither the TOTP step nor the recovery code was used up
        passwordGrant(mfa.username(), PASSWORD, mfa.nextCode())
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.access_token", not(emptyOrNullString())));
        passwordGrant(mfa.username(), PASSWORD, recoveryCode)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.access_token", not(emptyOrNullString())));
        assertThat(failedAttempts(mfa.username()), is(0));
    }

    // --- Hosted login ---

    @Test
    void hostedLogin_withoutMfa_isUnchanged() throws Exception {
        String username = newUser();

        MvcResult result = formLogin(new MockHttpSession(), username, PASSWORD);

        assertThat(result.getResponse().getRedirectedUrl(), is("/"));
        assertThat(authenticated((MockHttpSession) result.getRequest().getSession()), is(true));
    }

    @Test
    void hostedLogin_withMfa_leavesTheSessionPendingAndUnauthenticated() throws Exception {
        Mfa mfa = enableMfa(newUser());
        MockHttpSession session = new MockHttpSession();

        MvcResult result = formLogin(session, mfa.username(), PASSWORD);

        assertThat(result.getResponse().getRedirectedUrl(), is("/login/mfa"));
        assertThat(authenticated(session), is(false));
        assertThat(pending(session), notNullValue());
        assertThat(isLoginSessionOf(sessionRegistry, session, mfa.username()), is(false));
        // Neither a protected page nor the authorization endpoint accepts the session
        mockMvc.perform(get("/protected-page").session(session).accept(MediaType.TEXT_HTML))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("http://localhost/login"));
        mockMvc.perform(authorize(challenge()).session(session).accept(MediaType.TEXT_HTML))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("http://localhost/login"));
    }

    @Test
    void hostedLogin_wrongPassword_isUnchangedForMfaAccount() throws Exception {
        Mfa mfa = enableMfa(newUser());

        MvcResult result = formLogin(new MockHttpSession(), mfa.username(), "wrong-password");

        assertThat(result.getResponse().getRedirectedUrl(), is("/login?error"));
        assertThat(failedAttempts(mfa.username()), is(1));
    }

    @Test
    void codeForm_isRenderedWithCsrfToken() throws Exception {
        Mfa mfa = enableMfa(newUser());
        MockHttpSession session = new MockHttpSession();
        formLogin(session, mfa.username(), PASSWORD);

        mockMvc.perform(get("/login/mfa").session(session))
                .andExpect(status().isOk())
                .andExpect(content().contentTypeCompatibleWith(MediaType.TEXT_HTML))
                .andExpect(content().string(containsString("name=\"_csrf\"")))
                .andExpect(content().string(containsString("autocomplete=\"one-time-code\"")))
                .andExpect(content().string(containsString("recovery code")))
                .andExpect(content().string(containsString("href=\"/login\"")))
                .andExpect(content().string(containsString("action=\"/login/mfa\"")));
    }

    @Test
    void codeForm_withoutPendingLogin_redirectsToLogin() throws Exception {
        mockMvc.perform(get("/login/mfa")).andExpect(redirectedUrl("/login"));
        mockMvc.perform(post("/login/mfa").with(csrf()).with(address()).param("code", "123456"))
                .andExpect(redirectedUrl("/login"));
    }

    @Test
    void codeSubmission_withoutCsrfToken_isRejected() throws Exception {
        Mfa mfa = enableMfa(newUser());
        MockHttpSession session = new MockHttpSession();
        formLogin(session, mfa.username(), PASSWORD);

        mockMvc.perform(
                        post("/login/mfa")
                                .session(session)
                                .with(address())
                                .param("code", mfa.nextCode()))
                .andExpect(status().isForbidden());
        assertThat(authenticated(session), is(false));
    }

    @Test
    void wrongCode_redisplaysTheFormAndStaysPending() throws Exception {
        Mfa mfa = enableMfa(newUser());
        MockHttpSession session = new MockHttpSession();
        formLogin(session, mfa.username(), PASSWORD);

        submitCode(session, mfa.wrongCode())
                .andExpect(status().isUnauthorized())
                .andExpect(content().string(containsString("The code is not valid")))
                .andExpect(content().string(containsString("name=\"_csrf\"")));

        assertThat(pending(session), notNullValue());
        assertThat(authenticated(session), is(false));
        assertThat(failedAttempts(mfa.username()), is(1));
    }

    @Test
    void expiredPendingLogin_redirectsToLogin() throws Exception {
        Mfa mfa = enableMfa(newUser());
        MockHttpSession session = new MockHttpSession();
        formLogin(session, mfa.username(), PASSWORD);
        PendingMfaLogin current = pending(session);
        setStoredAttribute(
                sessionRepository,
                session,
                PendingMfaLogin.SESSION_ATTRIBUTE,
                new PendingMfaLogin(
                        current.username(),
                        current.authentication(),
                        CLOCK.instant().minus(Duration.ofMinutes(6)),
                        current.credentialsFingerprint()));

        submitCode(session, mfa.nextCode()).andExpect(redirectedUrl("/login?expired"));

        assertThat(pending(session), nullValue());
        assertThat(authenticated(session), is(false));
        mockMvc.perform(get("/login/mfa").session(session)).andExpect(redirectedUrl("/login"));
    }

    @Test
    void passwordChangeDuringPendingLogin_endsItWithoutAFailure() throws Exception {
        Mfa mfa = enableMfa(newUser());
        MockHttpSession session = new MockHttpSession();
        formLogin(session, mfa.username(), PASSWORD);
        assertThat(pending(session), notNullValue());
        // What a password change or reset stores; the pending session is not in the registry
        User user = userRepository.findByUsername(mfa.username()).orElseThrow();
        user.setPassword("{noop}Another-Password1");
        userRepository.saveAndFlush(user);

        submitCode(session, mfa.nextCode()).andExpect(redirectedUrl("/login?expired"));

        assertThat(pending(session), nullValue());
        assertThat(authenticated(session), is(false));
        assertThat(failedAttempts(mfa.username()), is(0));
    }

    @Test
    void mfaResetDuringPendingLogin_endsItWithoutAFailure() throws Exception {
        Mfa mfa = enableMfa(newUser());
        MockHttpSession session = new MockHttpSession();
        formLogin(session, mfa.username(), PASSWORD);
        mfaService.reset(mfa.username());

        submitCode(session, mfa.wrongCode()).andExpect(redirectedUrl("/login"));

        assertThat(pending(session), nullValue());
        assertThat(authenticated(session), is(false));
        assertThat(failedAttempts(mfa.username()), is(0));
    }

    @Test
    void lockoutByWrongCodes_endsThePendingLogin() throws Exception {
        Mfa mfa = enableMfa(newUser());
        MockHttpSession session = new MockHttpSession();
        formLogin(session, mfa.username(), PASSWORD);

        for (int i = 0; i < 4; i++) {
            submitCode(session, mfa.wrongCode()).andExpect(status().isUnauthorized());
        }
        submitCode(session, mfa.wrongCode()).andExpect(redirectedUrl("/login?error"));

        assertThat(pending(session), nullValue());
        assertThat(authenticated(session), is(false));
        // The locked account cannot start again either
        MvcResult again = formLogin(new MockHttpSession(), mfa.username(), PASSWORD);
        assertThat(again.getResponse().getRedirectedUrl(), is("/login?error"));
    }

    @Test
    void lockedAccount_cannotCompleteAPendingLogin() throws Exception {
        Mfa mfa = enableMfa(newUser());
        MockHttpSession session = new MockHttpSession();
        formLogin(session, mfa.username(), PASSWORD);
        // Locked by failures elsewhere, for example the password grant
        for (int i = 0; i < 5; i++) {
            passwordGrant(mfa.username(), PASSWORD, mfa.wrongCode());
        }

        submitCode(session, mfa.nextCode()).andExpect(redirectedUrl("/login?error"));

        assertThat(authenticated(session), is(false));
    }

    @Test
    void rightCode_completesTheAuthorizationCodeFlowWithPkce() throws Exception {
        Mfa mfa = enableMfa(newUser());
        MockHttpSession session = new MockHttpSession();
        String challenge = challenge();

        // An app opens the authorization endpoint and is sent to the hosted login
        mockMvc.perform(authorize(challenge).session(session).accept(MediaType.TEXT_HTML))
                .andExpect(redirectedUrl("http://localhost/login"));
        assertThat(
                formLogin(session, mfa.username(), PASSWORD).getResponse().getRedirectedUrl(),
                is("/login/mfa"));
        String pendingSessionId = storedId(session);

        MvcResult result = submitCode(session, mfa.nextCode()).andReturn();

        String saved = result.getResponse().getRedirectedUrl();
        assertThat(saved, startsWith("http://localhost/oauth2/authorize?"));
        assertThat(storedId(session), not(is(pendingSessionId)));
        assertThat(authenticated(session), is(true));
        assertThat(pending(session), nullValue());
        assertThat(isLoginSessionOf(sessionRegistry, session, mfa.username()), is(true));
        assertThat(failedAttempts(mfa.username()), is(0));

        MvcResult authorized =
                mockMvc.perform(get(URI.create(saved)).session(session))
                        .andExpect(status().is3xxRedirection())
                        .andReturn();
        String location = authorized.getResponse().getRedirectedUrl();
        assertThat(location, startsWith(MOBILE_REDIRECT));
        String code =
                UriComponentsBuilder.fromUriString(location)
                        .build()
                        .getQueryParams()
                        .getFirst("code");
        assertThat(code, notNullValue());

        MvcResult tokens =
                mockMvc.perform(
                                post("/oauth2/token")
                                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                        .accept(MediaType.APPLICATION_JSON)
                                        .param("grant_type", "authorization_code")
                                        .param("client_id", MOBILE_CLIENT)
                                        .param("code", code)
                                        .param("redirect_uri", MOBILE_REDIRECT)
                                        .param("code_verifier", VERIFIER))
                        .andExpect(status().isOk())
                        .andReturn();
        Map<?, ?> body =
                objectMapper.readValue(tokens.getResponse().getContentAsString(), Map.class);
        assertThat(body.get("access_token"), notNullValue());
        assertThat(body.get("refresh_token"), notNullValue());
    }

    @Test
    void recoveryCode_completesTheHostedLogin() throws Exception {
        Mfa mfa = enableMfa(newUser());
        MockHttpSession session = new MockHttpSession();
        formLogin(session, mfa.username(), PASSWORD);

        submitCode(session, mfa.recoveryCodes().get(1)).andExpect(redirectedUrl("/"));

        assertThat(authenticated(session), is(true));
    }

    // --- HTTP Basic ---

    @Test
    void httpBasic_isRefusedForMfaAccountOnly() throws Exception {
        String plain = newUser();
        Mfa mfa = enableMfa(newUser());

        // Authenticated, so the unknown page answers 404 rather than 401
        mockMvc.perform(get("/protected-page").with(httpBasic(plain, PASSWORD)))
                .andExpect(status().isNotFound());
        mockMvc.perform(get("/protected-page").with(httpBasic(mfa.username(), PASSWORD)))
                .andExpect(status().isUnauthorized());
    }

    // --- Helpers ---

    private record Mfa(String username, String secret, List<String> recoveryCodes, long step) {

        /** A code for a step after the one the enable request used. */
        String nextCode() {
            return MfaTestCodes.code(secret, step + 1);
        }

        String wrongCode() {
            return MfaTestCodes.wrongCode(secret, CLOCK.instant());
        }
    }

    private String newUser() {
        String username = "mfa-" + UUID.randomUUID().toString().substring(0, 8);
        UserDto user = new UserDto();
        user.setUsername(username);
        user.setPassword(PASSWORD);
        user.setEmailAddress(username + "@example.com");
        user.setRoles(Set.of(Role.ROLE_USER));
        userService.createUser(user);
        return username;
    }

    private Mfa enableMfa(String username) {
        String secret = mfaService.startSetup(username).secret();
        long step = MfaTestCodes.step(CLOCK.instant());
        List<String> recoveryCodes = mfaService.enable(username, MfaTestCodes.code(secret, step));
        return new Mfa(username, secret, recoveryCodes, step);
    }

    private int failedAttempts(String username) {
        return userRepository.findByUsername(username).orElseThrow().getFailedLoginAttempts();
    }

    private org.springframework.test.web.servlet.ResultActions passwordGrant(
            String username, String password, String mfaCode) throws Exception {
        return passwordGrant(username, password, mfaCode, "read");
    }

    private org.springframework.test.web.servlet.ResultActions passwordGrant(
            String username, String password, String mfaCode, String scope) throws Exception {
        MockHttpServletRequestBuilder request =
                post("/oauth2/token")
                        .with(httpBasic("test-client", "test-secret"))
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .accept(MediaType.APPLICATION_JSON)
                        .param("grant_type", "password")
                        .param("username", username)
                        .param("password", password)
                        .param("scope", scope);
        if (mfaCode != null) {
            request.param("mfa_code", mfaCode);
        }
        return mockMvc.perform(request);
    }

    private MvcResult formLogin(MockHttpSession session, String username, String password)
            throws Exception {
        return mockMvc.perform(
                        post("/login")
                                .session(session)
                                .with(csrf())
                                .with(address())
                                .param("username", username)
                                .param("password", password))
                .andExpect(status().is3xxRedirection())
                .andReturn();
    }

    private org.springframework.test.web.servlet.ResultActions submitCode(
            MockHttpSession session, String code) throws Exception {
        return mockMvc.perform(
                post("/login/mfa")
                        .session(session)
                        .with(csrf())
                        .with(address())
                        .param("code", code));
    }

    private PendingMfaLogin pending(MockHttpSession session) {
        return storedAttribute(sessionRepository, session, PendingMfaLogin.SESSION_ATTRIBUTE);
    }

    private boolean authenticated(MockHttpSession session) {
        return storedAttribute(
                        sessionRepository,
                        session,
                        HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY)
                != null;
    }

    /** A new client address per request, so the per-address rate limit stays out of the way. */
    private static RequestPostProcessor address() {
        int n = ADDRESSES.incrementAndGet();
        String address = "10.9." + (n / 250) + "." + (n % 250 + 1);
        return request -> {
            request.setRemoteAddr(address);
            return request;
        };
    }

    // The authorization endpoint reads the raw query string, so build the URI
    private static MockHttpServletRequestBuilder authorize(String challenge) {
        return get(
                UriComponentsBuilder.fromPath("/oauth2/authorize")
                        .queryParam("response_type", "code")
                        .queryParam("client_id", MOBILE_CLIENT)
                        .queryParam("redirect_uri", MOBILE_REDIRECT)
                        .queryParam("scope", "read write")
                        .queryParam("state", "xyz")
                        .queryParam("code_challenge", challenge)
                        .queryParam("code_challenge_method", "S256")
                        .build()
                        .encode()
                        .toUri());
    }

    private static String challenge() throws Exception {
        byte[] digest =
                MessageDigest.getInstance("SHA-256")
                        .digest(VERIFIER.getBytes(StandardCharsets.US_ASCII));
        return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
    }
}

package com.akbo.auth.api.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import com.akbo.auth.api.mfa.MfaService;
import com.akbo.auth.api.mfa.MfaTestCodes;
import com.akbo.auth.api.security.mfa.PendingMfaLogin;
import com.akbo.auth.api.service.AccountService;
import com.akbo.auth.api.service.UserService;
import com.akbo.auth.dto.AccountPasswordChangeDto;
import com.akbo.auth.dto.Role;
import com.akbo.auth.dto.UserDto;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.session.SessionInformation;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.savedrequest.SavedRequest;
import org.springframework.session.FindByIndexNameSessionRepository;
import org.springframework.session.Session;
import org.springframework.session.jdbc.JdbcIndexedSessionRepository;
import org.springframework.session.security.SpringSessionBackedSessionRegistry;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.convention.TestBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.util.UriComponentsBuilder;
import tools.jackson.databind.ObjectMapper;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Hosted-login sessions live in the database (Spring Session JDBC), so a login started on one
 * replica continues on another. Every request here carries the session cookie only, as a browser
 * does; nothing is kept in memory between requests. A second {@link JdbcIndexedSessionRepository}
 * over the same tables plays the other replica.
 */
@SpringBootTest(
        // Without a real port Spring Boot takes the application for a WAR and ignores
        // server.servlet.session.cookie
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        classes = com.akbo.auth.api.AuthApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(locations = "classpath:application-test.properties")
@DirtiesContext
class SessionStoreIntegrationTest {

    private static final String PASSWORD = "AdminPassword1!";
    private static final String NEW_PASSWORD = "Changed-Password2";
    private static final String CLIENT_ID = "albedo-mobile";
    private static final String REDIRECT_URI = "org.akbo.albedo.novels:/oauth2redirect";
    private static final String VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private static final String COOKIE = "SESSION";
    private static final Pattern CSRF_FIELD =
            Pattern.compile("name=\"_csrf\"[^>]*value=\"([^\"]+)\"");
    private static final AtomicInteger ADDRESSES = new AtomicInteger();

    /** Stopped application clock, so the TOTP step cannot move while a test runs. */
    private static final Clock CLOCK = Clock.fixed(Instant.now(), ZoneOffset.UTC);

    @TestBean Clock clock;

    static Clock clock() {
        return CLOCK;
    }

    @Autowired MockMvc mockMvc;
    @Autowired UserService userService;
    @Autowired AccountService accountService;
    @Autowired MfaService mfaService;
    @Autowired JdbcTemplate jdbcTemplate;
    @Autowired PlatformTransactionManager transactionManager;
    @Autowired ObjectMapper objectMapper;

    @Test
    void authorizationCodeFlow_continuesWithTheSessionReadBackFromTheStore() throws Exception {
        String username = newUser();

        // Unauthenticated: the authorization request is saved in a new stored session
        MvcResult start = mockMvc.perform(authorize().accept(MediaType.TEXT_HTML)).andReturn();
        assertThat(start.getResponse().getRedirectedUrl()).isEqualTo("http://localhost/login");
        Cookie anonymous = sessionCookie(start);
        Session saved = otherReplica().findById(id(anonymous));
        assertThat(saved).isNotNull();
        SavedRequest savedRequest = saved.getAttribute("SPRING_SECURITY_SAVED_REQUEST");
        assertThat(savedRequest.getRedirectUrl()).contains("/oauth2/authorize?");

        // Sign in with the CSRF token kept in the stored session
        MvcResult login = signIn(anonymous, username, PASSWORD);
        assertThat(login.getResponse().getRedirectedUrl()).isEqualTo(savedRequest.getRedirectUrl());
        Cookie signedIn = sessionCookie(login);
        assertThat(id(signedIn)).isNotEqualTo(id(anonymous));
        assertThat(otherReplica().findById(id(anonymous))).isNull();

        // The other replica sees the signed-in session, by id and by account
        FindByIndexNameSessionRepository<? extends Session> other = otherReplica();
        SecurityContext context =
                other.findById(id(signedIn))
                        .getAttribute(
                                HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY);
        assertThat(context.getAuthentication().getName()).isEqualTo(username);
        assertThat(other.findByPrincipalName(username)).containsOnlyKeys(id(signedIn));

        // The flow continues with nothing but the cookie
        String code =
                code(
                        mockMvc.perform(
                                        get(URI.create(savedRequest.getRedirectUrl()))
                                                .cookie(signedIn))
                                .andReturn());
        assertThat(exchange(code)).containsKey("access_token");
    }

    @Test
    void sessionExpiredOnAnotherReplica_isRefused() throws Exception {
        String username = newUser();
        Cookie session = signedInSession(username);
        code(mockMvc.perform(authorize().cookie(session)).andReturn());

        // Another replica ends the account's sessions through its own registry
        SpringSessionBackedSessionRegistry<?> otherRegistry =
                new SpringSessionBackedSessionRegistry<>(otherReplica());
        assertThat(otherRegistry.getAllSessions(username, false)).hasSize(1);
        otherRegistry.getAllSessions(username, false).forEach(SessionInformation::expireNow);

        MvcResult refused = mockMvc.perform(authorize().cookie(session)).andReturn();
        assertThat(refused.getResponse().getRedirectedUrl()).doesNotStartWith(REDIRECT_URI);
        assertThat(refused.getResponse().getRedirectedUrl()).endsWith("/login");
        assertThat(otherReplica().findById(id(session))).isNull();
    }

    @Test
    void passwordChange_expiresTheStoredLoginSessions() throws Exception {
        String username = newUser();
        Cookie first = signedInSession(username);
        Cookie second = signedInSession(username);

        AccountPasswordChangeDto change = new AccountPasswordChangeDto();
        change.setCurrentPassword(PASSWORD);
        change.setNewPassword(NEW_PASSWORD);
        accountService.changePassword(username, change);

        // Marked expired in the store, where every replica reads it
        SpringSessionBackedSessionRegistry<?> otherRegistry =
                new SpringSessionBackedSessionRegistry<>(otherReplica());
        for (Cookie session : new Cookie[] {first, second}) {
            assertThat(otherRegistry.getSessionInformation(id(session)).isExpired()).isTrue();
        }
        assertThat(otherRegistry.getAllSessions(username, false)).isEmpty();

        for (Cookie session : new Cookie[] {first, second}) {
            MvcResult refused = mockMvc.perform(authorize().cookie(session)).andReturn();
            assertThat(refused.getResponse().getRedirectedUrl()).doesNotStartWith(REDIRECT_URI);
            assertThat(otherReplica().findById(id(session))).isNull();
        }

        Cookie fresh = signedInSession(username, NEW_PASSWORD);
        assertThat(exchange(code(mockMvc.perform(authorize().cookie(fresh)).andReturn())))
                .containsKey("access_token");
    }

    @Test
    void pendingMfaLogin_survivesTheStore() throws Exception {
        String username = newUser();
        String secret = mfaService.startSetup(username).secret();
        long step = MfaTestCodes.step(CLOCK.instant());
        mfaService.enable(username, MfaTestCodes.code(secret, step));

        MvcResult start = mockMvc.perform(authorize().accept(MediaType.TEXT_HTML)).andReturn();
        MvcResult firstStep = signIn(sessionCookie(start), username, PASSWORD);
        assertThat(firstStep.getResponse().getRedirectedUrl()).isEqualTo("/login/mfa");
        Cookie pendingCookie = sessionCookie(firstStep);

        // The pending sign-in is stored, readable by another replica, and not a login session
        Session stored = otherReplica().findById(id(pendingCookie));
        PendingMfaLogin pending = stored.getAttribute(PendingMfaLogin.SESSION_ATTRIBUTE);
        assertThat(pending.username()).isEqualTo(username);
        assertThat(pending.authentication().getName()).isEqualTo(username);
        assertThat(
                        (Object)
                                stored.getAttribute(
                                        HttpSessionSecurityContextRepository
                                                .SPRING_SECURITY_CONTEXT_KEY))
                .isNull();
        assertThat(otherReplica().findByPrincipalName(username)).isEmpty();

        // The code form and its POST work with the cookie only
        MvcResult form = mockMvc.perform(get("/login/mfa").cookie(pendingCookie)).andReturn();
        assertThat(form.getResponse().getStatus()).isEqualTo(200);
        MvcResult secondStep =
                mockMvc.perform(
                                post("/login/mfa")
                                        .cookie(pendingCookie)
                                        .with(address())
                                        .param("_csrf", csrf(form))
                                        .param("code", MfaTestCodes.code(secret, step + 1)))
                        .andReturn();
        String resumed = secondStep.getResponse().getRedirectedUrl();
        assertThat(resumed).startsWith("http://localhost/oauth2/authorize?");
        Cookie signedIn = sessionCookie(secondStep);
        assertThat(
                        (Object)
                                otherReplica()
                                        .findById(id(signedIn))
                                        .getAttribute(PendingMfaLogin.SESSION_ATTRIBUTE))
                .isNull();
        assertThat(otherReplica().findByPrincipalName(username)).containsOnlyKeys(id(signedIn));

        String code = code(mockMvc.perform(get(URI.create(resumed)).cookie(signedIn)).andReturn());
        assertThat(exchange(code)).containsKey("access_token");
    }

    // --- Helpers ---

    /** The other replica: its own repository over the same session tables. */
    private FindByIndexNameSessionRepository<? extends Session> otherReplica() {
        return new JdbcIndexedSessionRepository(
                jdbcTemplate, new TransactionTemplate(transactionManager));
    }

    private String newUser() {
        String username = "session-" + UUID.randomUUID().toString().substring(0, 8);
        UserDto user = new UserDto();
        user.setUsername(username);
        user.setPassword(PASSWORD);
        user.setEmailAddress(username + "@example.com");
        user.setRoles(Set.of(Role.ROLE_USER));
        userService.createUser(user);
        return username;
    }

    private Cookie signedInSession(String username) throws Exception {
        return signedInSession(username, PASSWORD);
    }

    private Cookie signedInSession(String username, String password) throws Exception {
        MvcResult page = mockMvc.perform(get("/login")).andReturn();
        MvcResult login = signIn(sessionCookie(page), username, password);
        assertThat(login.getResponse().getRedirectedUrl()).isEqualTo("/");
        return sessionCookie(login);
    }

    /** Opens the login page with the session cookie, then posts the form with its CSRF token. */
    private MvcResult signIn(Cookie session, String username, String password) throws Exception {
        MvcResult page = mockMvc.perform(get("/login").cookie(session)).andReturn();
        assertThat(page.getResponse().getStatus()).isEqualTo(200);
        return mockMvc.perform(
                        post("/login")
                                .cookie(session)
                                .with(address())
                                .param("_csrf", csrf(page))
                                .param("username", username)
                                .param("password", password))
                .andReturn();
    }

    private static String csrf(MvcResult page) throws Exception {
        Matcher matcher = CSRF_FIELD.matcher(page.getResponse().getContentAsString());
        assertThat(matcher.find()).isTrue();
        return matcher.group(1);
    }

    /** The session cookie the response set; the session id changes on sign-in. */
    private static Cookie sessionCookie(MvcResult result) {
        Cookie cookie = result.getResponse().getCookie(COOKIE);
        assertThat(cookie).isNotNull();
        assertThat(cookie.isHttpOnly()).isTrue();
        assertThat(cookie.getAttribute("SameSite")).isEqualToIgnoringCase("Lax");
        return new Cookie(COOKIE, cookie.getValue());
    }

    /** The stored session id the cookie names (the cookie value is its Base64 encoding). */
    private static String id(Cookie cookie) {
        return new String(Base64.getDecoder().decode(cookie.getValue()), StandardCharsets.UTF_8);
    }

    private static String code(MvcResult result) {
        String location = result.getResponse().getRedirectedUrl();
        assertThat(location).startsWith(REDIRECT_URI);
        String code =
                UriComponentsBuilder.fromUriString(location)
                        .build()
                        .getQueryParams()
                        .getFirst("code");
        assertThat(code).isNotBlank();
        return code;
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> exchange(String code) throws Exception {
        MvcResult tokens =
                mockMvc.perform(
                                post("/oauth2/token")
                                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                        .accept(MediaType.APPLICATION_JSON)
                                        .param("grant_type", "authorization_code")
                                        .param("client_id", CLIENT_ID)
                                        .param("code", code)
                                        .param("redirect_uri", REDIRECT_URI)
                                        .param("code_verifier", VERIFIER))
                        .andReturn();
        assertThat(tokens.getResponse().getStatus()).isEqualTo(200);
        return (Map<String, Object>)
                objectMapper.readValue(tokens.getResponse().getContentAsString(), Map.class);
    }

    /** A new client address per request, so the per-address rate limit stays out of the way. */
    private static org.springframework.test.web.servlet.request.RequestPostProcessor address() {
        int n = ADDRESSES.incrementAndGet();
        String address = "10.91." + (n / 250) + "." + (n % 250 + 1);
        return request -> {
            request.setRemoteAddr(address);
            return request;
        };
    }

    // The authorization endpoint reads the raw query string, so build the URI
    private static MockHttpServletRequestBuilder authorize() throws Exception {
        return get(
                UriComponentsBuilder.fromPath("/oauth2/authorize")
                        .queryParam("response_type", "code")
                        .queryParam("client_id", CLIENT_ID)
                        .queryParam("redirect_uri", REDIRECT_URI)
                        .queryParam("scope", "read write")
                        .queryParam("state", "xyz")
                        .queryParam("code_challenge", challenge())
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

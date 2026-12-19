package com.akbo.auth.api.oauth;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;
import com.akbo.auth.api.service.UserService;
import com.akbo.auth.dao.entity.PasswordChangeRequest;
import com.akbo.auth.dao.entity.User;
import com.akbo.auth.dao.repository.PasswordResetRequestRepository;
import com.akbo.auth.dao.repository.UserRepository;
import com.akbo.auth.dto.Role;
import com.akbo.auth.dto.UserDto;
import com.akbo.auth.util.PasswordTools;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.springframework.web.util.UriComponentsBuilder;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TimeZone;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import javax.crypto.SecretKey;

/**
 * A password reset through {@code POST /public/change-password/} revokes the account like the
 * self-service change: refresh tokens and hosted-login sessions from before it stop working.
 */
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.MOCK,
        classes = com.akbo.auth.api.AuthApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(locations = "classpath:application-test.properties")
@DirtiesContext
class PasswordResetRevocationIntegrationTest {

    private static final String CLIENT_ID = "albedo-mobile";
    private static final String REDIRECT_URI = "org.akbo.albedo.novels:/oauth2redirect";
    private static final String PASSWORD = "AdminPassword1!";
    private static final String NEW_PASSWORD = "Changed-Password2";
    private static final String VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private static final AtomicInteger ADDRESS = new AtomicInteger();

    @Autowired MockMvc mockMvc;
    @Autowired UserService userService;
    @Autowired UserRepository userRepository;
    @Autowired PasswordResetRequestRepository passwordResetRequestRepository;
    @Autowired PasswordEncoder passwordEncoder;
    @Autowired SecretKey symKey;
    @Autowired JdbcTemplate jdbcTemplate;
    @Autowired ObjectMapper objectMapper;

    private static TimeZone originalTimeZone;

    // Same reason as MobilePkceIntegrationTest: lockout compares times in the system zone.
    @BeforeAll
    static void useUtc() {
        originalTimeZone = TimeZone.getDefault();
        TimeZone.setDefault(TimeZone.getTimeZone("UTC"));
    }

    @AfterAll
    static void restoreTimeZone() {
        TimeZone.setDefault(originalTimeZone);
    }

    @Test
    void reset_revokesRefreshTokensIssuedBeforeIt() throws Exception {
        createAccount("reset-refresh");
        Map<String, Object> passwordGrant = passwordGrant("reset-refresh", PASSWORD);
        MockHttpSession session = login("reset-refresh", PASSWORD);
        Map<String, Object> pkce = exchange(authorizeAndGetCode(session));

        reset(requestResetKey("reset-refresh"), NEW_PASSWORD).andExpect(status().isOk());

        User stored = userRepository.findByUsername("reset-refresh").orElseThrow();
        assertThat(passwordEncoder.matches(NEW_PASSWORD, stored.getPassword()), equalTo(true));
        expectRefreshRejected(
                post("/oauth2/token").with(httpBasic("test-client", "test-secret")),
                (String) passwordGrant.get("refresh_token"));
        expectRefreshRejected(
                post("/oauth2/token").param("client_id", CLIENT_ID),
                (String) pkce.get("refresh_token"));

        // The new password signs in
        passwordGrant("reset-refresh", NEW_PASSWORD);
    }

    @Test
    void reset_endsLoginSessionsEstablishedBeforeIt() throws Exception {
        createAccount("reset-session");
        MockHttpSession firstDevice = login("reset-session", PASSWORD);
        MockHttpSession secondDevice = login("reset-session", PASSWORD);
        authorizeAndGetCode(firstDevice);

        reset(requestResetKey("reset-session"), NEW_PASSWORD).andExpect(status().isOk());

        // Neither session can complete the authorization-code flow any more
        for (MockHttpSession session : new MockHttpSession[] {firstDevice, secondDevice}) {
            MvcResult result =
                    mockMvc.perform(authorizeRequest().session(session))
                            .andExpect(status().is3xxRedirection())
                            .andReturn();
            assertThat(result.getResponse().getRedirectedUrl(), not(startsWith(REDIRECT_URI)));
            assertThat(session.isInvalid(), equalTo(true));
        }

        MockHttpSession fresh = login("reset-session", NEW_PASSWORD);
        exchange(authorizeAndGetCode(fresh));
    }

    @Test
    void resetToken_usedConcurrently_succeedsExactlyOnce() throws Exception {
        for (int round = 0; round < 5; round++) {
            String username = "reset-race-" + round;
            createAccount(username);
            String key = requestResetKey(username);
            String[] passwords = {"Racing-Password-A1", "Racing-Password-B2"};
            int[] statuses = new int[2];
            CountDownLatch start = new CountDownLatch(1);
            ExecutorService pool = Executors.newFixedThreadPool(2);
            try {
                List<Future<Integer>> results = new ArrayList<>();
                for (String password : passwords) {
                    results.add(
                            pool.submit(
                                    () -> {
                                        start.await();
                                        return reset(key, password)
                                                .andReturn()
                                                .getResponse()
                                                .getStatus();
                                    }));
                }
                start.countDown();
                for (int i = 0; i < 2; i++) {
                    statuses[i] = results.get(i).get(30, TimeUnit.SECONDS);
                }
            } finally {
                pool.shutdownNow();
            }

            int[] sorted = statuses.clone();
            Arrays.sort(sorted);
            assertThat(Arrays.toString(sorted), equalTo("[200, 401]"));
            String winner = statuses[0] == 200 ? passwords[0] : passwords[1];
            User stored = userRepository.findByUsername(username).orElseThrow();
            assertThat(passwordEncoder.matches(winner, stored.getPassword()), equalTo(true));
        }
    }

    @Test
    void resetToken_isSingleUseAndEndsOtherOpenTokens() throws Exception {
        createAccount("reset-once");
        String earlier = requestResetKey("reset-once");
        String latest = requestResetKey("reset-once");

        reset(latest, NEW_PASSWORD).andExpect(status().isOk());

        reset(latest, "Another-Password3").andExpect(status().isUnauthorized());
        reset(earlier, "Another-Password3").andExpect(status().isUnauthorized());
        User stored = userRepository.findByUsername("reset-once").orElseThrow();
        assertThat(passwordEncoder.matches(NEW_PASSWORD, stored.getPassword()), equalTo(true));
    }

    @Test
    void resetToken_isRefusedAfterItsTtl() throws Exception {
        createAccount("reset-late");
        MockHttpSession session = login("reset-late", PASSWORD);
        String key = requestResetKey("reset-late");
        // A day back, well past the 15-minute TTL whatever zone offset the stored time carries
        int backdated =
                jdbcTemplate.update(
                        "UPDATE password_change_request SET created_time = DATEADD('DAY', -1,"
                                + " created_time) WHERE id = ?",
                        latestRequest("reset-late").getId());
        assertThat(backdated, equalTo(1));

        reset(key, NEW_PASSWORD).andExpect(status().isUnauthorized());

        User stored = userRepository.findByUsername("reset-late").orElseThrow();
        assertThat(passwordEncoder.matches(PASSWORD, stored.getPassword()), equalTo(true));
        // A refused reset revokes nothing
        authorizeAndGetCode(session);
    }

    @Test
    void reset_withMalformedKey_isUnauthorized() throws Exception {
        reset("not-a-reset-key", NEW_PASSWORD).andExpect(status().isUnauthorized());
    }

    // --- helpers -------------------------------------------------------------------------

    private void createAccount(String username) {
        UserDto user = new UserDto();
        user.setUsername(username);
        user.setPassword(PASSWORD);
        user.setEmailAddress(username + "@example.com");
        user.setRoles(Set.of(Role.ROLE_USER));
        userService.createUser(user);
    }

    /** Requests a reset and builds the key the notification would deliver. */
    private String requestResetKey(String username) throws Exception {
        mockMvc.perform(
                        get("/public/user/" + username + "/reset-password")
                                .with(remoteAddr(nextAddress())))
                .andExpect(status().isOk());
        PasswordChangeRequest request = latestRequest(username);
        return PasswordTools.encrypt(
                PasswordTools.urlAlgorithm,
                request.getId() + "|" + request.getRandomString(),
                symKey);
    }

    private PasswordChangeRequest latestRequest(String username) {
        return passwordResetRequestRepository.findAll().stream()
                .filter(request -> username.equals(request.getUser().getUsername()))
                .max(Comparator.comparing(PasswordChangeRequest::getId))
                .orElseThrow();
    }

    private ResultActions reset(String key, String newPassword) throws Exception {
        return mockMvc.perform(
                post("/public/change-password/")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(
                                objectMapper.writeValueAsString(
                                        Map.of("requestKey", key, "newPassword", newPassword))));
    }

    private Map<String, Object> passwordGrant(String username, String password) throws Exception {
        return read(
                mockMvc.perform(
                                post("/oauth2/token")
                                        .with(httpBasic("test-client", "test-secret"))
                                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                        .accept(MediaType.APPLICATION_JSON)
                                        .param("grant_type", "password")
                                        .param("username", username)
                                        .param("password", password)
                                        .param("scope", "read"))
                        .andExpect(status().isOk())
                        .andExpect(jsonPath("$.refresh_token", not(emptyOrNullString())))
                        .andReturn());
    }

    private void expectRefreshRejected(MockHttpServletRequestBuilder request, String refreshToken)
            throws Exception {
        mockMvc.perform(
                        request.contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                .accept(MediaType.APPLICATION_JSON)
                                .param("grant_type", "refresh_token")
                                .param("refresh_token", refreshToken))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error", equalTo("invalid_grant")));
    }

    private MockHttpSession login(String username, String password) throws Exception {
        MvcResult result =
                mockMvc.perform(
                                post("/login")
                                        .with(csrf())
                                        .with(remoteAddr(nextAddress()))
                                        .param("username", username)
                                        .param("password", password))
                        .andReturn();
        assertThat(result.getResponse().getRedirectedUrl(), equalTo("/"));
        MockHttpSession session = (MockHttpSession) result.getRequest().getSession(false);
        assertThat(session, notNullValue());
        return session;
    }

    // The authorization endpoint reads the raw query string, so parameters go in the URI.
    private MockHttpServletRequestBuilder authorizeRequest() throws Exception {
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

    private String authorizeAndGetCode(MockHttpSession session) throws Exception {
        MvcResult result =
                mockMvc.perform(authorizeRequest().session(session))
                        .andExpect(status().is3xxRedirection())
                        .andReturn();
        String location = result.getResponse().getRedirectedUrl();
        assertThat(location, startsWith(REDIRECT_URI));
        String code =
                UriComponentsBuilder.fromUriString(location)
                        .build()
                        .getQueryParams()
                        .getFirst("code");
        assertThat(code, notNullValue());
        return code;
    }

    private Map<String, Object> exchange(String code) throws Exception {
        return read(
                mockMvc.perform(
                                post("/oauth2/token")
                                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                        .accept(MediaType.APPLICATION_JSON)
                                        .param("grant_type", "authorization_code")
                                        .param("client_id", CLIENT_ID)
                                        .param("code", code)
                                        .param("redirect_uri", REDIRECT_URI)
                                        .param("code_verifier", VERIFIER))
                        .andExpect(status().isOk())
                        .andReturn());
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> read(MvcResult result) throws Exception {
        return objectMapper.readValue(result.getResponse().getContentAsString(), Map.class);
    }

    private static String challenge() throws Exception {
        byte[] digest =
                MessageDigest.getInstance("SHA-256")
                        .digest(VERIFIER.getBytes(StandardCharsets.US_ASCII));
        return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
    }

    /** Each login and reset request from its own address, so the rate limit never applies. */
    private static String nextAddress() {
        return "10.7.0." + ADDRESS.incrementAndGet();
    }

    private static RequestPostProcessor remoteAddr(String address) {
        return request -> {
            request.setRemoteAddr(address);
            return request;
        };
    }
}

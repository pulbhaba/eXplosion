package com.akbo.auth.api.oauth;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.*;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;
import com.akbo.auth.api.service.UserService;
import com.akbo.auth.dao.entity.User;
import com.akbo.auth.dao.entity.UserRole;
import com.akbo.auth.dao.repository.UserRepository;
import com.akbo.auth.dto.Role;
import com.akbo.auth.dto.UserDto;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.springframework.web.util.UriComponentsBuilder;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.Map;
import java.util.Set;

@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.MOCK,
        classes = com.akbo.auth.api.AuthApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(locations = "classpath:application-test.properties")
@org.springframework.test.annotation.DirtiesContext
class MobilePkceIntegrationTest {

    private static final String CLIENT_ID = "albedo-mobile";
    private static final String REDIRECT_URI = "org.akbo.albedo.novels:/oauth2redirect";
    private static final String PASSWORD = "AdminPassword1!";
    private static final String NEW_PASSWORD = "Changed-Password2";
    private static final String VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

    @Autowired MockMvc mockMvc;
    @Autowired UserService userService;
    @Autowired ObjectMapper objectMapper;
    @Autowired JwtDecoder jwtDecoder;
    @Autowired UserRepository userRepository;
    @Autowired RegisteredClientRepository registeredClientRepository;
    @Autowired org.springframework.security.core.session.SessionRegistry sessionRegistry;

    @BeforeEach
    void createUser() {
        try {
            userService.loadUserByUsername("mobileuser");
            return;
        } catch (UsernameNotFoundException notYetCreated) {
            // create below
        }
        UserDto user = new UserDto();
        user.setUsername("mobileuser");
        user.setPassword(PASSWORD);
        user.setEmailAddress("mobile@example.com");
        user.setRoles(Set.of(Role.ROLE_USER));
        userService.createUser(user);
    }

    @Test
    void mobileClient_isRegisteredAsPublicPkceClient() {
        var client = registeredClientRepository.findByClientId(CLIENT_ID);

        assertThat(client, notNullValue());
        assertThat(client.getClientSecret(), nullValue());
        assertThat(client.getClientSettings().isRequireProofKey(), is(true));
        assertThat(client.getTokenSettings().isReuseRefreshTokens(), is(false));
        assertThat(client.getRedirectUris(), contains(REDIRECT_URI));
        assertThat(
                client.getAuthorizationGrantTypes().stream().map(g -> g.getValue()).toList(),
                containsInAnyOrder("authorization_code", "refresh_token"));
    }

    @Test
    void authorize_unauthenticated_redirectsToHostedLogin() throws Exception {
        mockMvc.perform(authorizeRequest(challenge()).accept(MediaType.TEXT_HTML))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrlPattern("**/login"));
    }

    @Test
    void loginPage_isServedWithCsrfToken() throws Exception {
        mockMvc.perform(get("/login").accept(MediaType.TEXT_HTML))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("name=\"_csrf\"")))
                // Offered only once the deployment turns it on
                .andExpect(content().string(not(containsString("password-reset"))));
    }

    /** Where a second step that took too long leads: the sign-in starts again, same target. */
    @Test
    void login_afterAnExpiredSecondStep_stillReturnsToTheApplication() throws Exception {
        MockHttpSession session = new MockHttpSession();
        mockMvc.perform(authorizeRequest(challenge()).accept(MediaType.TEXT_HTML).session(session))
                .andExpect(redirectedUrlPattern("**/login"));
        mockMvc.perform(get("/login?expired").accept(MediaType.TEXT_HTML).session(session))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("name=\"_csrf\"")));
        mockMvc.perform(
                        post("/login")
                                .session(session)
                                .with(csrf())
                                .with(remoteAddr("10.0.0.78"))
                                .param("username", "mobileuser")
                                .param("password", PASSWORD))
                .andExpect(
                        header().string(
                                        "Location",
                                        startsWith("http://localhost/oauth2/authorize?")));
    }

    /** The page of a failed attempt must not replace the request that sign-in returns to. */
    @Test
    void login_afterAWrongPassword_stillReturnsToTheApplication() throws Exception {
        MockHttpSession session = new MockHttpSession();
        mockMvc.perform(authorizeRequest(challenge()).accept(MediaType.TEXT_HTML).session(session))
                .andExpect(redirectedUrlPattern("**/login"));
        mockMvc.perform(
                        post("/login")
                                .session(session)
                                .with(csrf())
                                .with(remoteAddr("10.0.0.77"))
                                .param("username", "mobileuser")
                                .param("password", "wrong"))
                .andExpect(redirectedUrl("/login?error"));
        mockMvc.perform(get("/login?error").accept(MediaType.TEXT_HTML).session(session))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("Invalid credentials")));
        mockMvc.perform(
                        post("/login")
                                .session(session)
                                .with(csrf())
                                .with(remoteAddr("10.0.0.77"))
                                .param("username", "mobileuser")
                                .param("password", PASSWORD))
                .andExpect(
                        header().string(
                                        "Location",
                                        startsWith("http://localhost/oauth2/authorize?")));
    }

    @Test
    void login_withoutCsrfToken_isRejected() throws Exception {
        mockMvc.perform(
                        post("/login")
                                .with(remoteAddr("10.0.0.1"))
                                .param("username", "mobileuser")
                                .param("password", PASSWORD))
                .andExpect(status().isForbidden());
    }

    @Test
    void authorizationCodeWithPkce_issuesTokensWithRolesClaim() throws Exception {
        MockHttpSession session = login("10.0.0.2", "mobileuser", PASSWORD);

        String code = authorizeAndGetCode(session, challenge());
        Map<String, Object> tokens = exchange(code, VERIFIER, 200);

        assertThat(tokens.get("access_token"), notNullValue());
        assertThat(tokens.get("refresh_token"), notNullValue());
        var jwt = jwtDecoder.decode((String) tokens.get("access_token"));
        assertThat(jwt.getClaimAsStringList("roles"), hasItem("ROLE_USER"));
        // No display name is set, so the name claim falls back to the username
        assertThat(jwt.getClaimAsString("name"), equalTo("mobileuser"));
        // The albedo profile keeps the username as sub
        assertThat(jwt.getSubject(), equalTo("mobileuser"));
        assertThat(jwt.getClaimAsString("preferred_username"), equalTo("mobileuser"));
    }

    @Test
    void tokenExchange_withWrongOrMissingVerifier_isRejected() throws Exception {
        MockHttpSession session = login("10.0.0.3", "mobileuser", PASSWORD);

        String code = authorizeAndGetCode(session, challenge());
        exchange(code, "a-different-verifier-value-that-does-not-match-0123456", 400);

        String secondCode = authorizeAndGetCode(session, challenge());
        mockMvc.perform(
                        post("/oauth2/token")
                                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                .param("grant_type", "authorization_code")
                                .param("client_id", CLIENT_ID)
                                .param("code", secondCode)
                                .param("redirect_uri", REDIRECT_URI))
                .andExpect(status().is4xxClientError());
    }

    @Test
    void authorize_withoutPkceChallenge_isRejected() throws Exception {
        MockHttpSession session = login("10.0.0.4", "mobileuser", PASSWORD);

        MvcResult result =
                mockMvc.perform(authorizeRequest(null, REDIRECT_URI, false).session(session))
                        .andReturn();

        String location = result.getResponse().getRedirectedUrl();
        assertThat(location, notNullValue());
        assertThat(location, containsString("error="));
        assertThat(location, not(containsString("code=")));
    }

    @Test
    void authorize_withUnregisteredRedirectUri_doesNotRedirect() throws Exception {
        MockHttpSession session = login("10.0.0.5", "mobileuser", PASSWORD);

        MvcResult result =
                mockMvc.perform(
                                authorizeRequest(challenge(), "https://evil.example/cb", true)
                                        .session(session))
                        .andReturn();

        assertThat(result.getResponse().getStatus(), is(400));
        assertThat(result.getResponse().getRedirectedUrl(), nullValue());
    }

    @Test
    void mobileClient_cannotUsePasswordOrClientCredentialsGrants() throws Exception {
        for (String grant : new String[] {"password", "client_credentials"}) {
            mockMvc.perform(
                            post("/oauth2/token")
                                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                    .param("grant_type", grant)
                                    .param("client_id", CLIENT_ID)
                                    .param("username", "mobileuser")
                                    .param("password", PASSWORD)
                                    .param("scope", "read"))
                    .andExpect(status().is4xxClientError());
        }
    }

    @Test
    void refreshToken_rotatesAndOldTokenIsRejected() throws Exception {
        MockHttpSession session = login("10.0.0.6", "mobileuser", PASSWORD);
        Map<String, Object> tokens =
                exchange(authorizeAndGetCode(session, challenge()), VERIFIER, 200);
        String refresh = (String) tokens.get("refresh_token");

        Map<String, Object> refreshed = refresh(refresh, 200);
        assertThat(refreshed.get("refresh_token"), not(equalTo(refresh)));

        refresh(refresh, 400);
    }

    @Test
    void refreshToken_reflectsRoleChangedAfterLogin() throws Exception {
        UserDto user = new UserDto();
        user.setUsername("mobileeditor");
        user.setPassword(PASSWORD);
        user.setEmailAddress("mobileeditor@example.com");
        user.setRoles(Set.of(Role.ROLE_USER));
        userService.createUser(user);

        MockHttpSession session = login("10.0.0.8", "mobileeditor", PASSWORD);
        Map<String, Object> tokens =
                exchange(authorizeAndGetCode(session, challenge()), VERIFIER, 200);
        assertThat(
                jwtDecoder
                        .decode((String) tokens.get("access_token"))
                        .getClaimAsStringList("roles"),
                contains("ROLE_USER"));

        User account = userRepository.findByUsername("mobileeditor").orElseThrow();
        account.getAuthorities().add(new UserRole(Role.ROLE_EDITOR));
        userRepository.save(account);

        Map<String, Object> refreshed = refresh((String) tokens.get("refresh_token"), 200);
        assertThat(
                jwtDecoder
                        .decode((String) refreshed.get("access_token"))
                        .getClaimAsStringList("roles"),
                contains("ROLE_EDITOR", "ROLE_USER"));
    }

    @Test
    void passwordChange_revokesRefreshTokensFromThePkceFlow() throws Exception {
        createMobileAccount("mobilepassword");
        MockHttpSession session = login("10.0.0.9", "mobilepassword", PASSWORD);
        Map<String, Object> tokens =
                exchange(authorizeAndGetCode(session, challenge()), VERIFIER, 200);

        changePassword((String) tokens.get("access_token"));

        Map<String, Object> refused = refresh((String) tokens.get("refresh_token"), 400);
        assertThat(refused.get("error"), equalTo("invalid_grant"));
    }

    @Test
    void passwordChange_endsLoginSessionsEstablishedBeforeIt() throws Exception {
        createMobileAccount("mobilesession");
        MockHttpSession firstDevice = login("10.0.0.10", "mobilesession", PASSWORD);
        MockHttpSession secondDevice = login("10.0.0.11", "mobilesession", PASSWORD);
        Map<String, Object> tokens =
                exchange(authorizeAndGetCode(firstDevice, challenge()), VERIFIER, 200);

        assertThat(sessionRegistry.getAllSessions("mobilesession", false).size(), equalTo(2));
        changePassword((String) tokens.get("access_token"));

        // Neither session can complete the authorization-code flow any more
        for (MockHttpSession session : new MockHttpSession[] {firstDevice, secondDevice}) {
            MvcResult result =
                    mockMvc.perform(authorizeRequest(challenge()).session(session))
                            .andExpect(status().is3xxRedirection())
                            .andReturn();
            assertThat(result.getResponse().getRedirectedUrl(), not(startsWith(REDIRECT_URI)));
            assertThat(session.isInvalid(), equalTo(true));
        }

        // Signing in again with the new password works
        MockHttpSession fresh = login("10.0.0.12", "mobilesession", NEW_PASSWORD);
        exchange(authorizeAndGetCode(fresh, challenge()), VERIFIER, 200);
    }

    @Test
    void revoke_withoutClientSecret_invalidatesRefreshToken() throws Exception {
        MockHttpSession session = login("10.0.0.7", "mobileuser", PASSWORD);
        Map<String, Object> tokens =
                exchange(authorizeAndGetCode(session, challenge()), VERIFIER, 200);
        String refresh = (String) tokens.get("refresh_token");

        mockMvc.perform(
                        post("/oauth2/revoke")
                                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                .param("client_id", CLIENT_ID)
                                .param("token", refresh)
                                .param("token_type_hint", "refresh_token"))
                .andExpect(status().isOk());

        refresh(refresh, 400);
    }

    @Test
    void login_isLockedOutAfterRepeatedFailures() throws Exception {
        UserDto user = new UserDto();
        user.setUsername("lockeduser");
        user.setPassword(PASSWORD);
        user.setEmailAddress("locked@example.com");
        user.setRoles(Set.of(Role.ROLE_USER));
        userService.createUser(user);

        // Default lockout threshold is 5 failures; use distinct client addresses so the
        // login rate limit does not interfere with this check.
        for (int i = 0; i < 5; i++) {
            mockMvc.perform(
                            post("/login")
                                    .with(csrf())
                                    .with(remoteAddr("10.1.0." + i))
                                    .param("username", "lockeduser")
                                    .param("password", "wrong-password"))
                    .andExpect(status().is3xxRedirection());
        }

        mockMvc.perform(
                        post("/login")
                                .with(csrf())
                                .with(remoteAddr("10.1.0.99"))
                                .param("username", "lockeduser")
                                .param("password", PASSWORD))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/login?error"));
    }

    @Test
    void login_isRateLimitedPerClientAddress() throws Exception {
        int tooManyAt = 0;
        for (int i = 1; i <= 8; i++) {
            MvcResult result =
                    mockMvc.perform(
                                    post("/login")
                                            .with(csrf())
                                            .with(remoteAddr("10.2.0.1"))
                                            .param("username", "nobody")
                                            .param("password", "wrong"))
                            .andReturn();
            if (result.getResponse().getStatus() == 429) {
                tooManyAt = i;
                break;
            }
        }
        assertThat(tooManyAt, greaterThan(0));
    }

    // --- helpers -------------------------------------------------------------------------

    private void createMobileAccount(String username) {
        UserDto user = new UserDto();
        user.setUsername(username);
        user.setPassword(PASSWORD);
        user.setEmailAddress(username + "@example.com");
        user.setRoles(Set.of(Role.ROLE_USER));
        userService.createUser(user);
    }

    private void changePassword(String accessToken) throws Exception {
        mockMvc.perform(
                        put("/user/me/password")
                                .header("Authorization", "Bearer " + accessToken)
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(
                                        "{\"currentPassword\":\""
                                                + PASSWORD
                                                + "\",\"newPassword\":\""
                                                + NEW_PASSWORD
                                                + "\"}"))
                .andExpect(status().isNoContent());
    }

    private MockHttpSession login(String address, String username, String password)
            throws Exception {
        MvcResult result =
                mockMvc.perform(
                                post("/login")
                                        .with(csrf())
                                        .with(remoteAddr(address))
                                        .param("username", username)
                                        .param("password", password))
                        .andReturn();
        if (!"/".equals(result.getResponse().getRedirectedUrl())) {
            Object last =
                    result.getRequest().getSession().getAttribute("SPRING_SECURITY_LAST_EXCEPTION");
            throw new AssertionError("login failed for " + username + ": " + last);
        }
        MockHttpSession session = (MockHttpSession) result.getRequest().getSession(false);
        assertThat(session, notNullValue());
        return session;
    }

    private org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder
            authorizeRequest(String challenge) {
        return authorizeRequest(challenge, REDIRECT_URI, true);
    }

    // The authorization endpoint reads the raw query string, so parameters must be part of the
    // URI rather than MockMvc request parameters.
    private org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder
            authorizeRequest(String challenge, String redirectUri, boolean withPkce) {
        UriComponentsBuilder uri =
                UriComponentsBuilder.fromPath("/oauth2/authorize")
                        .queryParam("response_type", "code")
                        .queryParam("client_id", CLIENT_ID)
                        .queryParam("redirect_uri", redirectUri)
                        .queryParam("scope", "read write")
                        .queryParam("state", "xyz");
        if (withPkce) {
            uri.queryParam("code_challenge", challenge).queryParam("code_challenge_method", "S256");
        }
        return get(uri.build().encode().toUri());
    }

    private String authorizeAndGetCode(MockHttpSession session, String challenge) throws Exception {
        MvcResult result =
                mockMvc.perform(authorizeRequest(challenge).session(session))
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

    @SuppressWarnings("unchecked")
    private Map<String, Object> exchange(String code, String verifier, int expectedStatus)
            throws Exception {
        MvcResult result =
                mockMvc.perform(
                                post("/oauth2/token")
                                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                        .accept(MediaType.APPLICATION_JSON)
                                        .param("grant_type", "authorization_code")
                                        .param("client_id", CLIENT_ID)
                                        .param("code", code)
                                        .param("redirect_uri", REDIRECT_URI)
                                        .param("code_verifier", verifier))
                        .andExpect(status().is(expectedStatus))
                        .andReturn();
        return objectMapper.readValue(result.getResponse().getContentAsString(), Map.class);
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> refresh(String refreshToken, int expectedStatus) throws Exception {
        MvcResult result =
                mockMvc.perform(
                                post("/oauth2/token")
                                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                        .accept(MediaType.APPLICATION_JSON)
                                        .param("grant_type", "refresh_token")
                                        .param("client_id", CLIENT_ID)
                                        .param("refresh_token", refreshToken))
                        .andExpect(status().is(expectedStatus))
                        .andReturn();
        return objectMapper.readValue(result.getResponse().getContentAsString(), Map.class);
    }

    private static RequestPostProcessor remoteAddr(String address) {
        return request -> {
            request.setRemoteAddr(address);
            return request;
        };
    }

    private static String challenge() throws Exception {
        byte[] digest =
                MessageDigest.getInstance("SHA-256")
                        .digest(VERIFIER.getBytes(StandardCharsets.US_ASCII));
        return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
    }
}

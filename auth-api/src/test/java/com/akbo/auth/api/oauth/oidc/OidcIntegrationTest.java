package com.akbo.auth.api.oauth.oidc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import com.akbo.auth.api.service.UserService;
import com.akbo.auth.dao.entity.User;
import com.akbo.auth.dao.repository.UserRepository;
import com.akbo.auth.dto.Role;
import com.akbo.auth.dto.UserDto;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.springframework.web.util.UriComponentsBuilder;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.Map;
import java.util.Set;

/**
 * The service as an OpenID Provider: discovery, ID tokens from the authorization-code flow with
 * PKCE, userinfo by granted scope and RP-initiated logout (end-session).
 */
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.MOCK,
        classes = com.akbo.auth.api.AuthApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(
        locations = "classpath:application-test.properties",
        properties = {
            "spring.profiles.active=default",
            "spring.datasource.url=jdbc:h2:mem:oidc-db;DB_CLOSE_DELAY=-1;MODE=MYSQL",
            "app.auth.clients[0].client-id=oidc-app",
            "app.auth.clients[0].type=public",
            "app.auth.clients[0].grant-types=authorization_code,refresh_token",
            "app.auth.clients[0].redirect-uris=https://app.example/callback",
            "app.auth.clients[0].post-logout-redirect-uris=https://app.example/signed-out",
            "app.auth.clients[0].scopes=openid,profile,email,read",
            "app.auth.clients[0].audiences=app-api",
            "app.auth.clients[1].client-id=password-app",
            "app.auth.clients[1].type=confidential",
            "app.auth.clients[1].secret=password-app-secret",
            "app.auth.clients[1].grant-types=password,refresh_token",
            "app.auth.clients[1].scopes=openid,profile,read"
        })
@DirtiesContext
class OidcIntegrationTest {

    private static final String ISSUER = "http://localhost:8080";
    private static final String CLIENT_ID = "oidc-app";
    private static final String REDIRECT_URI = "https://app.example/callback";
    private static final String POST_LOGOUT_REDIRECT_URI = "https://app.example/signed-out";
    private static final String USERNAME = "oidc-user";
    private static final String PASSWORD = "AdminPassword1!";
    private static final String EMAIL = "oidc-user@example.com";
    private static final String VERIFIER =
            "b2lkYy1pbnRlZ3JhdGlvbi10ZXN0LXZlcmlmaWVyLTAxMjM0NTY3ODk";

    @Autowired MockMvc mockMvc;
    @Autowired UserService userService;
    @Autowired ObjectMapper objectMapper;
    @Autowired JwtDecoder jwtDecoder;
    @Autowired UserRepository userRepository;

    @BeforeEach
    void createUser() {
        try {
            userService.loadUserByUsername(USERNAME);
            return;
        } catch (UsernameNotFoundException notYetCreated) {
            // create below
        }
        UserDto user = new UserDto();
        user.setUsername(USERNAME);
        user.setPassword(PASSWORD);
        user.setEmailAddress(EMAIL);
        user.setFirstName("Ada");
        user.setLastName("Lovelace");
        user.setDisplayName("Countess Ada");
        user.setRoles(Set.of(Role.ROLE_USER));
        userService.createUser(user);
    }

    @Test
    void discoveryDocument_advertisesTheProviderEndpoints() throws Exception {
        Map<String, Object> configuration =
                json(
                        mockMvc.perform(get("/.well-known/openid-configuration"))
                                .andExpect(status().isOk())
                                .andReturn());

        assertThat(configuration)
                .containsEntry("issuer", ISSUER)
                .containsEntry("authorization_endpoint", ISSUER + "/oauth2/authorize")
                .containsEntry("token_endpoint", ISSUER + "/oauth2/token")
                .containsEntry("jwks_uri", ISSUER + "/oauth2/jwks")
                .containsEntry("userinfo_endpoint", ISSUER + "/userinfo")
                .containsEntry("end_session_endpoint", ISSUER + "/connect/logout");
        assertThat(configuration.get("scopes_supported").toString())
                .contains("openid", "profile", "email");
        assertThat(configuration.get("code_challenge_methods_supported").toString())
                .contains("S256");
        // Dynamic client registration stays disabled
        assertThat(configuration).doesNotContainKey("registration_endpoint");
    }

    @Test
    void authorizationCodeWithPkce_issuesAnIdTokenForTheClient() throws Exception {
        MockHttpSession session = login("10.86.0.1");

        Map<String, Object> tokens = exchange(authorize(session, "openid profile", "n-0S6_WzA2Mj"));

        Jwt idToken = jwtDecoder.decode((String) tokens.get("id_token"));
        assertThat(idToken.getIssuer().toString()).isEqualTo(ISSUER);
        // The client has the default opaque subject type
        assertThat(idToken.getSubject()).isEqualTo(subject());
        assertThat(idToken.getClaimAsString("preferred_username")).isEqualTo(USERNAME);
        assertThat(idToken.getAudience()).containsExactly(CLIENT_ID);
        assertThat(idToken.getClaimAsString("azp")).isEqualTo(CLIENT_ID);
        assertThat(idToken.getClaimAsString("nonce")).isEqualTo("n-0S6_WzA2Mj");
        assertThat(idToken.getIssuedAt()).isNotNull();
        assertThat(idToken.getExpiresAt()).isAfter(idToken.getIssuedAt());
        assertThat(idToken.getClaims()).containsKeys("auth_time", "sid");
        assertThat(idToken.getClaims()).doesNotContainKey("roles");

        // The access token keeps the client's configured audiences
        Jwt accessToken = jwtDecoder.decode((String) tokens.get("access_token"));
        assertThat(accessToken.getAudience()).containsExactly("app-api");
        assertThat(accessToken.getSubject()).isEqualTo(subject());
        assertThat(accessToken.getClaimAsString("preferred_username")).isEqualTo(USERNAME);
    }

    @Test
    void authorizationCodeWithoutOpenid_issuesNoIdToken() throws Exception {
        MockHttpSession session = login("10.86.0.2");

        Map<String, Object> tokens = exchange(authorize(session, "read", null));

        assertThat(tokens).containsKey("access_token").doesNotContainKey("id_token");
    }

    @Test
    void userInfo_returnsTheClaimsOfTheGrantedScopes() throws Exception {
        MockHttpSession session = login("10.86.0.3");
        String accessToken =
                (String)
                        exchange(authorize(session, "openid profile email", "n1"))
                                .get("access_token");

        Map<String, Object> userInfo = userInfo(accessToken, 200);

        assertThat(userInfo)
                .containsEntry("sub", subject())
                .containsEntry("name", "Countess Ada")
                .containsEntry("preferred_username", USERNAME)
                .containsEntry("given_name", "Ada")
                .containsEntry("family_name", "Lovelace")
                .containsEntry("email", EMAIL)
                .containsEntry("email_verified", false);
    }

    @Test
    void userInfo_emailVerified_isTheStoredValue() throws Exception {
        User account = userRepository.findByUsername(USERNAME).orElseThrow();
        account.setEmailVerified(true);
        userRepository.save(account);
        try {
            MockHttpSession session = login("10.86.0.40");
            String accessToken =
                    (String)
                            exchange(authorize(session, "openid email", "n40")).get("access_token");

            assertThat(userInfo(accessToken, 200))
                    .containsEntry("email", EMAIL)
                    .containsEntry("email_verified", true);

            // Read when userinfo is called: a changed address is unverified at once
            account = userRepository.findByUsername(USERNAME).orElseThrow();
            account.setEmailAddress("changed-" + EMAIL);
            userRepository.save(account);
            assertThat(userInfo(accessToken, 200))
                    .containsEntry("email", "changed-" + EMAIL)
                    .containsEntry("email_verified", false);
        } finally {
            account = userRepository.findByUsername(USERNAME).orElseThrow();
            account.setEmailAddress(EMAIL);
            account.setEmailVerified(false);
            userRepository.save(account);
        }
    }

    @Test
    void userInfo_withOpenidOnly_returnsOnlyTheSubject() throws Exception {
        MockHttpSession session = login("10.86.0.4");
        String accessToken =
                (String) exchange(authorize(session, "openid", "n2")).get("access_token");

        assertThat(userInfo(accessToken, 200)).containsOnlyKeys("sub");
    }

    @Test
    void userInfo_withoutOpenidOrToken_isRefused() throws Exception {
        MockHttpSession session = login("10.86.0.5");
        String accessToken =
                (String) exchange(authorize(session, "read", null)).get("access_token");

        mockMvc.perform(get("/userinfo").header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/userinfo")).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/userinfo").header(HttpHeaders.AUTHORIZATION, "Bearer not-a-jwt"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void authorize_unauthenticatedNonBrowserRequest_stillRedirectsToLogin() throws Exception {
        for (MediaType accept : new MediaType[] {MediaType.APPLICATION_JSON, MediaType.ALL}) {
            MvcResult result =
                    mockMvc.perform(
                                    get(UriComponentsBuilder.fromPath("/oauth2/authorize")
                                                    .queryParam("response_type", "code")
                                                    .queryParam("client_id", CLIENT_ID)
                                                    .queryParam("redirect_uri", REDIRECT_URI)
                                                    .queryParam("scope", "openid")
                                                    .queryParam("code_challenge", challenge())
                                                    .queryParam("code_challenge_method", "S256")
                                                    .build()
                                                    .encode()
                                                    .toUri())
                                            .accept(accept))
                            .andExpect(status().is3xxRedirection())
                            .andReturn();
            assertThat(result.getResponse().getRedirectedUrl())
                    .as(accept.toString())
                    .endsWith("/login");
        }
    }

    @Test
    void authorize_withABearerTokenAndNoSession_redirectsToLoginWithoutACode() throws Exception {
        MockHttpSession session = login("10.86.0.9");
        String accessToken =
                (String) exchange(authorize(session, "openid", "n9")).get("access_token");

        MvcResult result =
                mockMvc.perform(
                                get(UriComponentsBuilder.fromPath("/oauth2/authorize")
                                                .queryParam("response_type", "code")
                                                .queryParam("client_id", CLIENT_ID)
                                                .queryParam("redirect_uri", REDIRECT_URI)
                                                .queryParam("scope", "openid")
                                                .queryParam("state", "xyz")
                                                .queryParam("code_challenge", challenge())
                                                .queryParam("code_challenge_method", "S256")
                                                .build()
                                                .encode()
                                                .toUri())
                                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken))
                        .andExpect(status().is3xxRedirection())
                        .andReturn();

        assertThat(result.getResponse().getRedirectedUrl())
                .doesNotContain("code=")
                .endsWith("/login");
        assertThat(userInfo(accessToken, 200)).containsEntry("sub", subject());
    }

    @Test
    void endSession_logsOutAndRedirectsToTheRegisteredUri() throws Exception {
        MockHttpSession session = login("10.86.0.6");
        String idToken = (String) exchange(authorize(session, "openid", "n3")).get("id_token");

        MvcResult result =
                mockMvc.perform(
                                endSession(
                                                "id_token_hint", idToken,
                                                "client_id", CLIENT_ID,
                                                "post_logout_redirect_uri",
                                                        POST_LOGOUT_REDIRECT_URI,
                                                "state", "bye")
                                        .session(session))
                        .andReturn();

        assertThat(result.getResponse().getErrorMessage()).isNull();
        assertThat(result.getResponse().getRedirectedUrl())
                .isEqualTo(POST_LOGOUT_REDIRECT_URI + "?state=bye");
        assertThat(session.isInvalid()).isTrue();
    }

    @Test
    void endSession_withAnUnregisteredRedirectUri_isRejectedWithoutRedirect() throws Exception {
        MockHttpSession session = login("10.86.0.7");
        String idToken = (String) exchange(authorize(session, "openid", "n4")).get("id_token");

        for (String redirectUri :
                new String[] {
                    "https://evil.example/signed-out",
                    REDIRECT_URI,
                    POST_LOGOUT_REDIRECT_URI + "/extra"
                }) {
            MvcResult result =
                    mockMvc.perform(
                                    endSession(
                                                    "id_token_hint", idToken,
                                                    "post_logout_redirect_uri", redirectUri)
                                            .session(session))
                            .andExpect(status().isBadRequest())
                            .andReturn();
            assertThat(result.getResponse().getRedirectedUrl()).as(redirectUri).isNull();
            assertThat(result.getResponse().getErrorMessage())
                    .as(redirectUri)
                    .contains("post_logout_redirect_uri");
        }
        // Without an ID token hint the request is refused as well
        mockMvc.perform(
                        endSession("post_logout_redirect_uri", POST_LOGOUT_REDIRECT_URI)
                                .session(session))
                .andExpect(status().isBadRequest());
        assertThat(session.isInvalid()).isFalse();
    }

    @Test
    void passwordGrant_stillStripsOpenidAndIssuesNoIdToken() throws Exception {
        Map<String, Object> tokens =
                json(
                        mockMvc.perform(
                                        post("/oauth2/token")
                                                .with(
                                                        httpBasic(
                                                                "password-app",
                                                                "password-app-secret"))
                                                .with(remoteAddr("10.86.0.8"))
                                                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                                .param("grant_type", "password")
                                                .param("username", USERNAME)
                                                .param("password", PASSWORD)
                                                .param("scope", "openid read"))
                                .andExpect(status().isOk())
                                .andReturn());

        assertThat(tokens).doesNotContainKey("id_token");
        assertThat((String) tokens.get("scope")).doesNotContain("openid");
        userInfo((String) tokens.get("access_token"), 403);
    }

    // --- helpers -------------------------------------------------------------------------

    private String subject() {
        return userRepository.findByUsername(USERNAME).orElseThrow().getSubject();
    }

    private MockHttpSession login(String address) throws Exception {
        MvcResult result =
                mockMvc.perform(
                                post("/login")
                                        .with(csrf())
                                        .with(remoteAddr(address))
                                        .param("username", USERNAME)
                                        .param("password", PASSWORD))
                        .andReturn();
        assertThat(result.getResponse().getRedirectedUrl()).isEqualTo("/");
        MockHttpSession session = (MockHttpSession) result.getRequest().getSession(false);
        assertThat(session).isNotNull();
        return session;
    }

    // The authorization endpoint reads the raw query string, so parameters must be part of the URI
    private String authorize(MockHttpSession session, String scope, String nonce) throws Exception {
        UriComponentsBuilder uri =
                UriComponentsBuilder.fromPath("/oauth2/authorize")
                        .queryParam("response_type", "code")
                        .queryParam("client_id", CLIENT_ID)
                        .queryParam("redirect_uri", REDIRECT_URI)
                        .queryParam("scope", scope)
                        .queryParam("state", "xyz")
                        .queryParam("code_challenge", challenge())
                        .queryParam("code_challenge_method", "S256");
        if (nonce != null) {
            uri.queryParam("nonce", nonce);
        }
        MvcResult result =
                mockMvc.perform(get(uri.build().encode().toUri()).session(session))
                        .andExpect(status().is3xxRedirection())
                        .andReturn();
        String location = result.getResponse().getRedirectedUrl();
        assertThat(location).startsWith(REDIRECT_URI + "?");
        String code =
                UriComponentsBuilder.fromUriString(location)
                        .build()
                        .getQueryParams()
                        .getFirst("code");
        assertThat(code).isNotNull();
        return code;
    }

    // The end-session endpoint also reads GET parameters from the raw query string
    private static MockHttpServletRequestBuilder endSession(String... parameters) {
        UriComponentsBuilder uri = UriComponentsBuilder.fromPath("/connect/logout");
        for (int i = 0; i < parameters.length; i += 2) {
            uri.queryParam(parameters[i], parameters[i + 1]);
        }
        return get(uri.build().encode().toUri());
    }

    private Map<String, Object> exchange(String code) throws Exception {
        return json(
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

    private Map<String, Object> userInfo(String accessToken, int expectedStatus) throws Exception {
        MvcResult result =
                mockMvc.perform(
                                get("/userinfo")
                                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken))
                        .andExpect(status().is(expectedStatus))
                        .andReturn();
        return expectedStatus == 200 ? json(result) : Map.of();
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> json(MvcResult result) throws Exception {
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

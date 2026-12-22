package com.akbo.auth.api.oauth;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;
import com.akbo.auth.api.service.UserService;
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
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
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

/** The public {@code albedo-cli} client: Authorization Code + PKCE with a loopback redirect. */
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.MOCK,
        classes = com.akbo.auth.api.AuthApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(locations = "classpath:application-test.properties")
@org.springframework.test.annotation.DirtiesContext
class CliPkceIntegrationTest {

    private static final String CLIENT_ID = "albedo-cli";
    private static final String REGISTERED_REDIRECT_URI = "http://127.0.0.1/callback";
    private static final String REDIRECT_URI = "http://127.0.0.1:53682/callback";
    private static final String OTHER_PORT_REDIRECT_URI = "http://127.0.0.1:41999/callback";
    private static final String USERNAME = "cliuser";
    private static final String PASSWORD = "AdminPassword1!";
    private static final String VERIFIER = "Zm9vYmFyLWNsaS12ZXJpZmllci0wMTIzNDU2Nzg5YWJjZGVmZ2g";

    @Autowired MockMvc mockMvc;
    @Autowired UserService userService;
    @Autowired ObjectMapper objectMapper;
    @Autowired JwtDecoder jwtDecoder;
    @Autowired RegisteredClientRepository registeredClientRepository;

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
        user.setEmailAddress("cli@example.com");
        user.setRoles(Set.of(Role.ROLE_USER, Role.ROLE_EDITOR));
        userService.createUser(user);
    }

    @Test
    void cliClient_isRegisteredAsPublicPkceClient() {
        var client = registeredClientRepository.findByClientId(CLIENT_ID);

        assertThat(client, notNullValue());
        assertThat(client.getClientSecret(), nullValue());
        assertThat(
                client.getClientAuthenticationMethods(), contains(ClientAuthenticationMethod.NONE));
        assertThat(client.getClientSettings().isRequireProofKey(), is(true));
        assertThat(client.getClientSettings().isRequireAuthorizationConsent(), is(false));
        assertThat(client.getTokenSettings().isReuseRefreshTokens(), is(false));
        assertThat(client.getRedirectUris(), contains(REGISTERED_REDIRECT_URI));
        assertThat(client.getScopes(), containsInAnyOrder("read", "write"));
        assertThat(
                client.getAuthorizationGrantTypes().stream().map(g -> g.getValue()).toList(),
                containsInAnyOrder("authorization_code", "refresh_token"));
        var mobile = registeredClientRepository.findByClientId("albedo-mobile");
        assertThat(
                client.getTokenSettings().getAccessTokenTimeToLive(),
                equalTo(mobile.getTokenSettings().getAccessTokenTimeToLive()));
        assertThat(
                client.getTokenSettings().getRefreshTokenTimeToLive(),
                equalTo(mobile.getTokenSettings().getRefreshTokenTimeToLive()));
    }

    @Test
    void authorize_withLoopbackRedirectOnAnyPort_returnsCode() throws Exception {
        MockHttpSession session = login("10.3.0.1");

        for (String redirectUri : new String[] {REDIRECT_URI, OTHER_PORT_REDIRECT_URI}) {
            String code = authorizeAndGetCode(session, redirectUri);
            Map<String, Object> tokens = exchange(code, redirectUri, VERIFIER, 200);
            assertThat(tokens.get("access_token"), notNullValue());
        }
    }

    @Test
    void authorize_withNonLoopbackOrOtherRedirect_isRejectedWithoutRedirect() throws Exception {
        MockHttpSession session = login("10.3.0.2");

        for (String redirectUri :
                new String[] {
                    "http://localhost:53682/callback",
                    "http://10.0.0.1:53682/callback",
                    "http://127.0.0.2:53682/callback",
                    "http://127.0.0.1:53682/other",
                    "http://127.0.0.1:53682/callback/extra",
                    "https://127.0.0.1:53682/callback",
                    "http://127.0.0.1:53682/callback?x=1",
                    "https://evil.example/callback"
                }) {
            MvcResult result =
                    mockMvc.perform(authorizeRequest(redirectUri, null).session(session))
                            .andReturn();
            assertThat(redirectUri, result.getResponse().getStatus(), is(400));
            assertThat(redirectUri, result.getResponse().getRedirectedUrl(), nullValue());
        }
    }

    @Test
    void authorize_unauthenticated_redirectsToHostedLogin() throws Exception {
        mockMvc.perform(authorizeRequest(REDIRECT_URI, null).accept(MediaType.TEXT_HTML))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrlPattern("**/login"));
    }

    @Test
    void authorize_promptLoginWithLoopbackPort_showsLoginPage() throws Exception {
        MockHttpSession session = login("10.3.0.3");

        MvcResult result =
                mockMvc.perform(authorizeRequest(REDIRECT_URI, "login").session(session))
                        .andExpect(status().is3xxRedirection())
                        .andReturn();

        assertThat(result.getResponse().getRedirectedUrl(), endsWith("/login"));
        assertThat(session.isInvalid(), is(true));
    }

    @Test
    void authorize_promptNoneWithoutSession_answersLoopbackRedirect() throws Exception {
        MvcResult result =
                mockMvc.perform(authorizeRequest(REDIRECT_URI, "none"))
                        .andExpect(status().is3xxRedirection())
                        .andReturn();

        String location = result.getResponse().getRedirectedUrl();
        assertThat(location, startsWith(REDIRECT_URI + "?"));
        assertThat(location, containsString("error=login_required"));
        assertThat(location, containsString("state=xyz"));
    }

    @Test
    void tokenExchange_withClientIdAndVerifier_issuesTokensForTheCliAudience() throws Exception {
        MockHttpSession session = login("10.3.0.4");

        Map<String, Object> tokens =
                exchange(authorizeAndGetCode(session, REDIRECT_URI), REDIRECT_URI, VERIFIER, 200);

        assertThat(tokens.get("refresh_token"), notNullValue());
        var jwt = jwtDecoder.decode((String) tokens.get("access_token"));
        assertThat(jwt.getAudience(), contains(CLIENT_ID));
        assertThat(jwt.getSubject(), equalTo(USERNAME));
        assertThat(jwt.getClaimAsString("preferred_username"), equalTo(USERNAME));
        assertThat(jwt.getClaimAsStringList("roles"), hasItems("ROLE_USER", "ROLE_EDITOR"));
        assertThat(jwt.getClaimAsString("name"), equalTo(USERNAME));
    }

    @Test
    void tokenExchange_withWrongOrMissingVerifier_isRejected() throws Exception {
        MockHttpSession session = login("10.3.0.5");

        String code = authorizeAndGetCode(session, REDIRECT_URI);
        exchange(code, REDIRECT_URI, "a-different-verifier-value-that-does-not-match-0123456", 400);

        String secondCode = authorizeAndGetCode(session, REDIRECT_URI);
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
    void cliClient_cannotUsePasswordOrClientCredentialsGrants() throws Exception {
        for (String grant : new String[] {"password", "client_credentials"}) {
            mockMvc.perform(
                            post("/oauth2/token")
                                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                    .param("grant_type", grant)
                                    .param("client_id", CLIENT_ID)
                                    .param("username", USERNAME)
                                    .param("password", PASSWORD)
                                    .param("scope", "read"))
                    .andExpect(status().is4xxClientError());
        }
    }

    @Test
    void refreshToken_withClientIdOnly_rotatesAndOldTokenIsRejected() throws Exception {
        MockHttpSession session = login("10.3.0.6");
        Map<String, Object> tokens =
                exchange(authorizeAndGetCode(session, REDIRECT_URI), REDIRECT_URI, VERIFIER, 200);
        String refresh = (String) tokens.get("refresh_token");

        Map<String, Object> refreshed = refresh(refresh, 200);
        assertThat(refreshed.get("refresh_token"), not(equalTo(refresh)));
        assertThat(
                jwtDecoder.decode((String) refreshed.get("access_token")).getAudience(),
                contains(CLIENT_ID));

        refresh(refresh, 400);
    }

    @Test
    void revoke_withClientIdOnly_invalidatesRefreshToken() throws Exception {
        MockHttpSession session = login("10.3.0.7");
        Map<String, Object> tokens =
                exchange(authorizeAndGetCode(session, REDIRECT_URI), REDIRECT_URI, VERIFIER, 200);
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

    // --- helpers -------------------------------------------------------------------------

    private MockHttpSession login(String address) throws Exception {
        MvcResult result =
                mockMvc.perform(
                                post("/login")
                                        .with(csrf())
                                        .with(remoteAddr(address))
                                        .param("username", USERNAME)
                                        .param("password", PASSWORD))
                        .andReturn();
        if (!"/".equals(result.getResponse().getRedirectedUrl())) {
            Object last =
                    result.getRequest().getSession().getAttribute("SPRING_SECURITY_LAST_EXCEPTION");
            throw new AssertionError("login failed for " + USERNAME + ": " + last);
        }
        MockHttpSession session = (MockHttpSession) result.getRequest().getSession(false);
        assertThat(session, notNullValue());
        return session;
    }

    // The authorization endpoint reads the raw query string, so parameters must be part of the
    // URI rather than MockMvc request parameters.
    private MockHttpServletRequestBuilder authorizeRequest(String redirectUri, String prompt)
            throws Exception {
        UriComponentsBuilder uri =
                UriComponentsBuilder.fromPath("/oauth2/authorize")
                        .queryParam("response_type", "code")
                        .queryParam("client_id", CLIENT_ID)
                        .queryParam("redirect_uri", redirectUri)
                        .queryParam("scope", "read write")
                        .queryParam("state", "xyz")
                        .queryParam("code_challenge", challenge())
                        .queryParam("code_challenge_method", "S256");
        if (prompt != null) {
            uri.queryParam("prompt", prompt);
        }
        return get(uri.build().encode().toUri());
    }

    private String authorizeAndGetCode(MockHttpSession session, String redirectUri)
            throws Exception {
        MvcResult result =
                mockMvc.perform(authorizeRequest(redirectUri, null).session(session))
                        .andExpect(status().is3xxRedirection())
                        .andReturn();
        String location = result.getResponse().getRedirectedUrl();
        assertThat(location, startsWith(redirectUri + "?"));
        String code =
                UriComponentsBuilder.fromUriString(location)
                        .build()
                        .getQueryParams()
                        .getFirst("code");
        assertThat(code, notNullValue());
        return code;
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> exchange(
            String code, String redirectUri, String verifier, int expectedStatus) throws Exception {
        MvcResult result =
                mockMvc.perform(
                                post("/oauth2/token")
                                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                        .accept(MediaType.APPLICATION_JSON)
                                        .param("grant_type", "authorization_code")
                                        .param("client_id", CLIENT_ID)
                                        .param("code", code)
                                        .param("redirect_uri", redirectUri)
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

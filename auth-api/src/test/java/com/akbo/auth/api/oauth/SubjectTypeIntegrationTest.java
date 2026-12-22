package com.akbo.auth.api.oauth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import com.akbo.auth.api.service.UserService;
import com.akbo.auth.dao.repository.UserRepository;
import com.akbo.auth.dto.Role;
import com.akbo.auth.dto.UserDto;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.annotation.DirtiesContext;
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
import java.util.UUID;

/**
 * The {@code sub} of access tokens, ID tokens and userinfo follows each client's subject type,
 * tokens always carry {@code preferred_username}, and the service's own API accepts tokens of both
 * types, resolving an opaque subject to its account by the immutable subject.
 */
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.MOCK,
        classes = com.akbo.auth.api.AuthApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(
        locations = "classpath:application-test.properties",
        properties = {
            "spring.profiles.active=default",
            "spring.datasource.url=jdbc:h2:mem:subject-type-db;DB_CLOSE_DELAY=-1;MODE=MYSQL",
            // Authorization code, default (opaque) subject type
            "app.auth.clients[0].client-id=opaque-app",
            "app.auth.clients[0].type=public",
            "app.auth.clients[0].grant-types=authorization_code,refresh_token",
            "app.auth.clients[0].redirect-uris=https://opaque.example/callback",
            "app.auth.clients[0].scopes=openid,profile,read",
            // Authorization code, username subject type
            "app.auth.clients[1].client-id=username-app",
            "app.auth.clients[1].type=public",
            "app.auth.clients[1].grant-types=authorization_code,refresh_token",
            "app.auth.clients[1].redirect-uris=https://username.example/callback",
            "app.auth.clients[1].scopes=openid,profile,read",
            "app.auth.clients[1].subject-type=username",
            // Password grant, explicit opaque subject type
            "app.auth.clients[2].client-id=opaque-password",
            "app.auth.clients[2].type=confidential",
            "app.auth.clients[2].secret=opaque-password-secret",
            "app.auth.clients[2].grant-types=password,refresh_token",
            "app.auth.clients[2].scopes=read,write",
            "app.auth.clients[2].subject-type=opaque",
            // Password grant, username subject type
            "app.auth.clients[3].client-id=username-password",
            "app.auth.clients[3].type=confidential",
            "app.auth.clients[3].secret=username-password-secret",
            "app.auth.clients[3].grant-types=password,refresh_token",
            "app.auth.clients[3].scopes=read,write",
            "app.auth.clients[3].subject-type=username"
        })
@DirtiesContext
class SubjectTypeIntegrationTest {

    private static final String PASSWORD = "AdminPassword1!";
    private static final String VERIFIER =
            "c3ViamVjdC10eXBlLWludGVncmF0aW9uLXRlc3QtdmVyaWZpZXItMDE";

    @Autowired MockMvc mockMvc;
    @Autowired UserService userService;
    @Autowired UserRepository userRepository;
    @Autowired ObjectMapper objectMapper;
    @Autowired JwtDecoder jwtDecoder;
    @Autowired JdbcTemplate jdbcTemplate;

    @Test
    void newAccount_getsADistinctUuidSubject() {
        String first = subjectOf(createUser("subject-new-1"));
        String second = subjectOf(createUser("subject-new-2"));

        assertThat(UUID.fromString(first).toString()).isEqualTo(first);
        assertThat(UUID.fromString(first).version()).isEqualTo(4);
        assertThat(second).isNotEqualTo(first);
        assertThat(userService.getUser("subject-new-1").getSubject()).isEqualTo(first);
    }

    @Test
    void authorizationCode_opaqueClient_issuesTheOpaqueSubjectEverywhere() throws Exception {
        String username = createUser("subject-code-opaque");
        Map<String, Object> tokens =
                authorizationCode(
                        login(username, "10.87.0.1"), "opaque-app", "https://opaque.example");

        Jwt idToken = jwtDecoder.decode((String) tokens.get("id_token"));
        Jwt accessToken = jwtDecoder.decode((String) tokens.get("access_token"));
        Map<String, Object> userInfo = userInfo((String) tokens.get("access_token"));

        String subject = subjectOf(username);
        assertThat(idToken.getSubject()).isEqualTo(subject);
        assertThat(accessToken.getSubject()).isEqualTo(subject);
        assertThat(userInfo).containsEntry("sub", subject);
        assertThat(idToken.getClaimAsString("preferred_username")).isEqualTo(username);
        assertThat(accessToken.getClaimAsString("preferred_username")).isEqualTo(username);
        assertThat(userInfo).containsEntry("preferred_username", username);

        // A refreshed access token keeps the subject
        Jwt refreshed =
                jwtDecoder.decode(
                        (String)
                                refresh("opaque-app", (String) tokens.get("refresh_token"))
                                        .get("access_token"));
        assertThat(refreshed.getSubject()).isEqualTo(subject);
        assertThat(refreshed.getClaimAsString("preferred_username")).isEqualTo(username);
    }

    @Test
    void authorizationCode_usernameClient_issuesTheUsernameEverywhere() throws Exception {
        String username = createUser("subject-code-username");
        Map<String, Object> tokens =
                authorizationCode(
                        login(username, "10.87.0.2"), "username-app", "https://username.example");

        Jwt idToken = jwtDecoder.decode((String) tokens.get("id_token"));
        Jwt accessToken = jwtDecoder.decode((String) tokens.get("access_token"));

        assertThat(idToken.getSubject()).isEqualTo(username);
        assertThat(accessToken.getSubject()).isEqualTo(username);
        assertThat(userInfo((String) tokens.get("access_token"))).containsEntry("sub", username);
        assertThat(idToken.getClaimAsString("preferred_username")).isEqualTo(username);
        assertThat(accessToken.getClaimAsString("preferred_username")).isEqualTo(username);
    }

    @Test
    void passwordGrant_followsTheClientsSubjectType() throws Exception {
        String username = createUser("subject-password");

        Map<String, Object> opaque =
                passwordGrant("opaque-password", "opaque-password-secret", username, "10.87.0.3");
        Jwt opaqueToken = jwtDecoder.decode((String) opaque.get("access_token"));
        assertThat(opaqueToken.getSubject()).isEqualTo(subjectOf(username));
        assertThat(opaqueToken.getClaimAsString("preferred_username")).isEqualTo(username);

        Map<String, Object> plain =
                passwordGrant(
                        "username-password", "username-password-secret", username, "10.87.0.4");
        Jwt usernameToken = jwtDecoder.decode((String) plain.get("access_token"));
        assertThat(usernameToken.getSubject()).isEqualTo(username);
        assertThat(usernameToken.getClaimAsString("preferred_username")).isEqualTo(username);

        // The refresh-token grant rebuilds the token with the same subject
        Map<String, Object> refreshed =
                json(
                        mockMvc.perform(
                                        post("/oauth2/token")
                                                .with(
                                                        httpBasic(
                                                                "opaque-password",
                                                                "opaque-password-secret"))
                                                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                                .param("grant_type", "refresh_token")
                                                .param(
                                                        "refresh_token",
                                                        (String) opaque.get("refresh_token")))
                                .andExpect(status().isOk())
                                .andReturn());
        assertThat(jwtDecoder.decode((String) refreshed.get("access_token")).getSubject())
                .isEqualTo(subjectOf(username));
    }

    @Test
    void ownApi_acceptsOpaqueAndUsernameSubjects() throws Exception {
        String username = createUser("subject-api");
        String opaque = accessToken("opaque-password", username, "10.87.0.5");
        String plain = accessToken("username-password", username, "10.87.0.6");

        for (String token : new String[] {opaque, plain}) {
            Map<String, Object> account = json(me(token, 200));
            assertThat(account)
                    .containsEntry("username", username)
                    .containsEntry("subject", subjectOf(username));
            mockMvc.perform(
                            get("/user/" + username)
                                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                    .andExpect(status().isOk());
            mockMvc.perform(
                            get("/user/me/mfa")
                                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                    .andExpect(status().isOk());
        }

        // Logout with the opaque token revokes it
        mockMvc.perform(post("/user/logout").header(HttpHeaders.AUTHORIZATION, "Bearer " + opaque))
                .andExpect(status().isNoContent());
        me(opaque, 401);
        me(plain, 200);
    }

    @Test
    void ownApi_resolvesAnOpaqueSubjectByTheSubject_notByTheUsernameClaim() throws Exception {
        String username = createUser("subject-renamed");
        String subject = subjectOf(username);
        String token = accessToken("opaque-password", username, "10.87.0.7");

        // No API renames an account; an operator could. The token still names the old username
        jdbcTemplate.update(
                "update users set username = ? where subject = ?", "subject-renamed-2", subject);
        createUser(username);

        assertThat(json(me(token, 200)))
                .containsEntry("username", "subject-renamed-2")
                .containsEntry("subject", subject);
    }

    @Test
    void ownApi_refusesAnOpaqueSubjectThatMatchesNoAccount() throws Exception {
        String username = createUser("subject-orphan");
        String token = accessToken("opaque-password", username, "10.87.0.8");

        jdbcTemplate.update(
                "update users set subject = ? where username = ?",
                UUID.randomUUID().toString(),
                username);

        me(token, 401);
    }

    // --- helpers -------------------------------------------------------------------------

    private String createUser(final String username) {
        try {
            userService.loadUserByUsername(username);
            return username;
        } catch (UsernameNotFoundException notYetCreated) {
            // create below
        }
        UserDto user = new UserDto();
        user.setUsername(username);
        user.setPassword(PASSWORD);
        user.setEmailAddress(username + "@example.com");
        user.setRoles(Set.of(Role.ROLE_USER));
        userService.createUser(user);
        return username;
    }

    private String subjectOf(final String username) {
        return userRepository.findByUsername(username).orElseThrow().getSubject();
    }

    private MvcResult me(final String token, final int expectedStatus) throws Exception {
        return mockMvc.perform(get("/user/me").header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().is(expectedStatus))
                .andReturn();
    }

    private String accessToken(final String clientId, final String username, final String address)
            throws Exception {
        return (String)
                passwordGrant(clientId, clientId + "-secret", username, address)
                        .get("access_token");
    }

    private Map<String, Object> passwordGrant(
            final String clientId, final String secret, final String username, final String address)
            throws Exception {
        return json(
                mockMvc.perform(
                                post("/oauth2/token")
                                        .with(httpBasic(clientId, secret))
                                        .with(remoteAddr(address))
                                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                        .param("grant_type", "password")
                                        .param("username", username)
                                        .param("password", PASSWORD)
                                        .param("scope", "read"))
                        .andExpect(status().isOk())
                        .andReturn());
    }

    private MockHttpSession login(final String username, final String address) throws Exception {
        MvcResult result =
                mockMvc.perform(
                                post("/login")
                                        .with(csrf())
                                        .with(remoteAddr(address))
                                        .param("username", username)
                                        .param("password", PASSWORD))
                        .andReturn();
        assertThat(result.getResponse().getRedirectedUrl()).isEqualTo("/");
        MockHttpSession session = (MockHttpSession) result.getRequest().getSession(false);
        assertThat(session).isNotNull();
        return session;
    }

    private Map<String, Object> authorizationCode(
            final MockHttpSession session, final String clientId, final String origin)
            throws Exception {
        String redirectUri = origin + "/callback";
        // The authorization endpoint reads the raw query string
        MvcResult authorized =
                mockMvc.perform(
                                get(UriComponentsBuilder.fromPath("/oauth2/authorize")
                                                .queryParam("response_type", "code")
                                                .queryParam("client_id", clientId)
                                                .queryParam("redirect_uri", redirectUri)
                                                .queryParam("scope", "openid profile read")
                                                .queryParam("state", "xyz")
                                                .queryParam("nonce", "n-87")
                                                .queryParam("code_challenge", challenge())
                                                .queryParam("code_challenge_method", "S256")
                                                .build()
                                                .encode()
                                                .toUri())
                                        .session(session))
                        .andExpect(status().is3xxRedirection())
                        .andReturn();
        String code =
                UriComponentsBuilder.fromUriString(authorized.getResponse().getRedirectedUrl())
                        .build()
                        .getQueryParams()
                        .getFirst("code");
        assertThat(code).isNotNull();
        return json(
                mockMvc.perform(
                                post("/oauth2/token")
                                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                        .accept(MediaType.APPLICATION_JSON)
                                        .param("grant_type", "authorization_code")
                                        .param("client_id", clientId)
                                        .param("code", code)
                                        .param("redirect_uri", redirectUri)
                                        .param("code_verifier", VERIFIER))
                        .andExpect(status().isOk())
                        .andReturn());
    }

    private Map<String, Object> refresh(final String clientId, final String refreshToken)
            throws Exception {
        return json(
                mockMvc.perform(
                                post("/oauth2/token")
                                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                        .param("grant_type", "refresh_token")
                                        .param("client_id", clientId)
                                        .param("refresh_token", refreshToken))
                        .andExpect(status().isOk())
                        .andReturn());
    }

    private Map<String, Object> userInfo(final String accessToken) throws Exception {
        return json(
                mockMvc.perform(
                                get("/userinfo")
                                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken))
                        .andExpect(status().isOk())
                        .andReturn());
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> json(final MvcResult result) throws Exception {
        return objectMapper.readValue(result.getResponse().getContentAsString(), Map.class);
    }

    private static RequestPostProcessor remoteAddr(final String address) {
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

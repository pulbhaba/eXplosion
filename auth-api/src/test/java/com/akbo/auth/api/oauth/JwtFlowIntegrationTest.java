package com.akbo.auth.api.oauth;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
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
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.Map;
import java.util.Set;

@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.MOCK,
        classes = com.akbo.auth.api.AuthApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(locations = "classpath:application-test.properties")
@org.springframework.test.annotation.DirtiesContext
class JwtFlowIntegrationTest {

    @Autowired MockMvc mockMvc;
    @Autowired UserService userService;
    @Autowired ObjectMapper objectMapper;
    @Autowired JwtDecoder jwtDecoder;
    @Autowired UserRepository userRepository;

    @BeforeEach
    void setUp() {
        UserDto user = new UserDto();
        user.setUsername("testuser");
        user.setPassword("AdminPassword1!");
        user.setEmailAddress("test@example.com");
        user.setRoles(Set.of(Role.ROLE_USER));
        userService.createUser(user);
    }

    @Test
    void fullJwtFlow_obtainingAndUsingToken() throws Exception {
        // 1. Obtain JWT token using password grant
        MvcResult tokenResult =
                mockMvc.perform(
                                post("/oauth2/token")
                                        .with(httpBasic("test-client", "test-secret"))
                                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                        .accept(MediaType.APPLICATION_JSON)
                                        .param("grant_type", "password")
                                        .param("username", "testuser")
                                        .param("password", "AdminPassword1!")
                                        .param("scope", "read"))
                        .andExpect(status().isOk())
                        .andExpect(jsonPath("$.access_token", not(emptyOrNullString())))
                        .andReturn();

        String responseContent = tokenResult.getResponse().getContentAsString();
        Map<String, Object> responseMap = objectMapper.readValue(responseContent, Map.class);
        String accessToken = (String) responseMap.get("access_token");

        assertThat(
                jwtDecoder.decode(accessToken).getClaimAsStringList("roles"), hasItem("ROLE_USER"));

        // 2. Use the token to access a protected resource
        mockMvc.perform(
                        get("/user/testuser")
                                .header("Authorization", "Bearer " + accessToken)
                                .accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username", equalTo("testuser")));
    }

    @Test
    void publicRegistration_alwaysAssignsEnabledUserRole() throws Exception {
        mockMvc.perform(
                        post("/public/user/register")
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(
                                        """
                                        {
                                          "id": 12345,
                                          "username": "publicuser",
                                          "password": "AdminPassword1!",
                                          "emailAddress": "public@example.com",
                                          "enabled": false,
                                          "roles": ["ROLE_ADMIN", "ROLE_EDITOR"]
                                        }
                                        """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username", equalTo("publicuser")))
                .andExpect(jsonPath("$.enabled", equalTo(true)))
                .andExpect(jsonPath("$.roles[0]", equalTo("ROLE_USER")));

        String accessToken = issueAccessToken("publicuser");
        assertThat(
                jwtDecoder.decode(accessToken).getClaimAsStringList("roles"),
                contains("ROLE_USER"));
    }

    @Test
    void logout_revokesAccessTokenAndRefreshToken() throws Exception {
        MvcResult tokenResult =
                mockMvc.perform(
                                post("/oauth2/token")
                                        .with(httpBasic("test-client", "test-secret"))
                                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                        .accept(MediaType.APPLICATION_JSON)
                                        .param("grant_type", "password")
                                        .param("username", "testuser")
                                        .param("password", "AdminPassword1!")
                                        .param("scope", "read"))
                        .andExpect(status().isOk())
                        .andExpect(jsonPath("$.access_token", not(emptyOrNullString())))
                        .andExpect(jsonPath("$.refresh_token", not(emptyOrNullString())))
                        .andReturn();

        String responseContent = tokenResult.getResponse().getContentAsString();
        Map<String, Object> responseMap = objectMapper.readValue(responseContent, Map.class);
        String accessToken = (String) responseMap.get("access_token");
        String refreshToken = (String) responseMap.get("refresh_token");

        mockMvc.perform(
                        post("/user/logout")
                                .header("Authorization", "Bearer " + accessToken)
                                .contentType(MediaType.APPLICATION_JSON)
                                .content("{\"refreshToken\":\"" + refreshToken + "\"}"))
                .andExpect(status().isNoContent());

        mockMvc.perform(
                        get("/user/testuser")
                                .header("Authorization", "Bearer " + accessToken)
                                .accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(
                        post("/oauth2/token")
                                .with(httpBasic("test-client", "test-secret"))
                                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                .accept(MediaType.APPLICATION_JSON)
                                .param("grant_type", "refresh_token")
                                .param("refresh_token", refreshToken))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error", equalTo("invalid_grant")));
    }

    @Test
    void adminPaths_requireAdminRole() throws Exception {
        String userAccessToken = issueAccessToken("testuser");

        mockMvc.perform(
                        get("/admin/promotions")
                                .header("Authorization", "Bearer " + userAccessToken)
                                .accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden());

        UserDto admin = new UserDto();
        admin.setUsername("admin");
        admin.setPassword("AdminPassword1!");
        admin.setEmailAddress("admin@example.com");
        admin.setRoles(Set.of(Role.ROLE_ADMIN));
        userService.createUser(admin);

        String adminAccessToken = issueAccessToken("admin");

        mockMvc.perform(
                        get("/admin/promotions")
                                .header("Authorization", "Bearer " + adminAccessToken)
                                .accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk());
    }

    @Test
    void roleUpdateRequestFlow_approvesEditorRoleAndEmitsRoleInNewToken() throws Exception {
        UserDto admin = new UserDto();
        admin.setUsername("roleadmin");
        admin.setPassword("AdminPassword1!");
        admin.setEmailAddress("roleadmin@example.com");
        admin.setRoles(Set.of(Role.ROLE_ADMIN));
        userService.createUser(admin);

        Map<String, Object> userTokens = issueTokens("testuser");
        String userAccessToken = (String) userTokens.get("access_token");
        MvcResult requestResult =
                mockMvc.perform(
                                post("/user/role-requests")
                                        .header("Authorization", "Bearer " + userAccessToken)
                                        .contentType(MediaType.APPLICATION_JSON)
                                        .accept(MediaType.APPLICATION_JSON)
                                        .content(
                                                """
                                                {
                                                  "requestedRole": "ROLE_EDITOR",
                                                  "evidence": "Ready to publish reviewed novels."
                                                }
                                                """))
                        .andExpect(status().isOk())
                        .andExpect(jsonPath("$.username", equalTo("testuser")))
                        .andExpect(jsonPath("$.requestedRole", equalTo("ROLE_EDITOR")))
                        .andExpect(jsonPath("$.status", equalTo("PENDING")))
                        .andReturn();

        Map<String, Object> roleRequest =
                objectMapper.readValue(requestResult.getResponse().getContentAsString(), Map.class);
        Number requestId = (Number) roleRequest.get("id");
        String adminAccessToken = issueAccessToken("roleadmin");

        mockMvc.perform(
                        get("/admin/promotions")
                                .queryParam("status", "PENDING")
                                .header("Authorization", "Bearer " + adminAccessToken)
                                .accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(greaterThanOrEqualTo(1))));

        mockMvc.perform(
                        post("/admin/promotions/{requestId}/approve", requestId.longValue())
                                .header("Authorization", "Bearer " + adminAccessToken)
                                .contentType(MediaType.APPLICATION_JSON)
                                .accept(MediaType.APPLICATION_JSON)
                                .content("{\"reason\":\"approved\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status", equalTo("APPROVED")))
                .andExpect(jsonPath("$.resolvedBy", equalTo("roleadmin")));

        String refreshedUserAccessToken = issueAccessToken("testuser");
        assertThat(
                jwtDecoder.decode(refreshedUserAccessToken).getClaimAsStringList("roles"),
                hasItem("ROLE_EDITOR"));

        // The session opened before the approval picks the role up on its next refresh
        Map<String, Object> refreshed = refresh((String) userTokens.get("refresh_token"));
        assertThat(
                jwtDecoder
                        .decode((String) refreshed.get("access_token"))
                        .getClaimAsStringList("roles"),
                contains("ROLE_EDITOR", "ROLE_USER"));
    }

    @Test
    void refreshGrant_afterPasswordGrant_returnsNewAccessToken() throws Exception {
        Map<String, Object> tokens = issueTokens("testuser");
        String accessToken = (String) tokens.get("access_token");
        String refreshToken = (String) tokens.get("refresh_token");
        assertThat(refreshToken, not(emptyOrNullString()));

        Map<String, Object> refreshed = refresh(refreshToken);
        String refreshedAccessToken = (String) refreshed.get("access_token");

        assertThat(refreshedAccessToken, not(emptyOrNullString()));
        assertThat(refreshedAccessToken, not(equalTo(accessToken)));
        assertThat(refreshed.get("refresh_token"), notNullValue());

        Jwt original = jwtDecoder.decode(accessToken);
        Jwt renewed = jwtDecoder.decode(refreshedAccessToken);
        assertThat(renewed.getSubject(), equalTo("testuser"));
        // The albedo profile keeps the username as sub and adds it as preferred_username
        assertThat(original.getSubject(), equalTo("testuser"));
        assertThat(original.getClaimAsString("preferred_username"), equalTo("testuser"));
        assertThat(renewed.getClaimAsString("preferred_username"), equalTo("testuser"));
        assertThat(renewed.getClaimAsStringList("roles"), contains("ROLE_USER"));
        assertThat(renewed.getIssuer(), equalTo(original.getIssuer()));
        assertThat(renewed.getAudience(), equalTo(original.getAudience()));
        assertThat(renewed.getId(), not(equalTo(original.getId())));

        mockMvc.perform(
                        get("/user/testuser")
                                .header("Authorization", "Bearer " + refreshedAccessToken)
                                .accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username", equalTo("testuser")));
    }

    @Test
    void refreshGrant_afterPasswordGrantWithoutScope_succeedsWithoutOpenid() throws Exception {
        Map<String, Object> tokens = issueTokens("testuser", null);
        assertThat((String) tokens.get("scope"), not(containsString("openid")));

        Map<String, Object> refreshed = refresh((String) tokens.get("refresh_token"));

        assertThat((String) refreshed.get("scope"), not(containsString("openid")));
        assertThat(
                jwtDecoder.decode((String) refreshed.get("access_token")).getSubject(),
                equalTo("testuser"));
    }

    @Test
    void refreshGrant_afterPasswordGrantRequestingOpenid_succeeds() throws Exception {
        Map<String, Object> tokens = issueTokens("testuser", "openid read");
        assertThat(tokens.get("scope"), equalTo("read"));

        Map<String, Object> refreshed = refresh((String) tokens.get("refresh_token"));

        assertThat(refreshed.get("scope"), equalTo("read"));
    }

    @Test
    void refreshGrant_reflectsRoleChangedAfterLogin() throws Exception {
        UserDto promoted = new UserDto();
        promoted.setUsername("promoteduser");
        promoted.setPassword("AdminPassword1!");
        promoted.setEmailAddress("promoted@example.com");
        promoted.setRoles(Set.of(Role.ROLE_USER));
        userService.createUser(promoted);

        Map<String, Object> tokens = issueTokens("promoteduser");
        assertThat(
                jwtDecoder
                        .decode((String) tokens.get("access_token"))
                        .getClaimAsStringList("roles"),
                contains("ROLE_USER"));

        User account = userRepository.findByUsername("promoteduser").orElseThrow();
        account.getAuthorities().add(new UserRole(Role.ROLE_EDITOR));
        userRepository.save(account);

        Map<String, Object> refreshed = refresh((String) tokens.get("refresh_token"));

        assertThat(
                jwtDecoder
                        .decode((String) refreshed.get("access_token"))
                        .getClaimAsStringList("roles"),
                contains("ROLE_EDITOR", "ROLE_USER"));
    }

    @Test
    void refreshGrant_forDisabledAccount_isRejected() throws Exception {
        String refreshToken = refreshTokenForNewUser("disableduser");

        User account = userRepository.findByUsername("disableduser").orElseThrow();
        account.setEnabled(false);
        userRepository.save(account);

        expectRefreshRejected(refreshToken);
    }

    @Test
    void refreshGrant_forDeletedAccount_isRejected() throws Exception {
        String refreshToken = refreshTokenForNewUser("deleteduser");

        userService.deleteUser("deleteduser");

        expectRefreshRejected(refreshToken);
    }

    @Test
    void refreshGrant_forLockedAccount_isRejected() throws Exception {
        String refreshToken = refreshTokenForNewUser("lockeduser");

        User account = userRepository.findByUsername("lockeduser").orElseThrow();
        account.setAccountNonLocked(false);
        account.setLockedUntil(LocalDateTime.now(ZoneOffset.UTC).plusHours(1));
        userRepository.save(account);

        expectRefreshRejected(refreshToken);
    }

    @Test
    void refreshGrant_forAccountWithExpiredCredentials_isRejected() throws Exception {
        String refreshToken = refreshTokenForNewUser("expiredcredentialsuser");

        User account = userRepository.findByUsername("expiredcredentialsuser").orElseThrow();
        account.setCredentialsNonExpired(false);
        userRepository.save(account);

        expectRefreshRejected(refreshToken);
    }

    private String refreshTokenForNewUser(String username) throws Exception {
        UserDto user = new UserDto();
        user.setUsername(username);
        user.setPassword("AdminPassword1!");
        user.setEmailAddress(username + "@example.com");
        user.setRoles(Set.of(Role.ROLE_USER));
        userService.createUser(user);

        String refreshToken = (String) issueTokens(username).get("refresh_token");
        assertThat(refreshToken, not(emptyOrNullString()));
        return refreshToken;
    }

    private void expectRefreshRejected(String refreshToken) throws Exception {
        mockMvc.perform(
                        post("/oauth2/token")
                                .with(httpBasic("test-client", "test-secret"))
                                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                .accept(MediaType.APPLICATION_JSON)
                                .param("grant_type", "refresh_token")
                                .param("refresh_token", refreshToken))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error", equalTo("invalid_grant")));
    }

    private Map<String, Object> refresh(String refreshToken) throws Exception {
        MvcResult result =
                mockMvc.perform(
                                post("/oauth2/token")
                                        .with(httpBasic("test-client", "test-secret"))
                                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                        .accept(MediaType.APPLICATION_JSON)
                                        .param("grant_type", "refresh_token")
                                        .param("refresh_token", refreshToken))
                        .andExpect(status().isOk())
                        .andExpect(jsonPath("$.access_token", not(emptyOrNullString())))
                        .andReturn();
        return objectMapper.readValue(result.getResponse().getContentAsString(), Map.class);
    }

    private String issueAccessToken(String username) throws Exception {
        return (String) issueTokens(username).get("access_token");
    }

    private Map<String, Object> issueTokens(String username) throws Exception {
        return issueTokens(username, "read");
    }

    private Map<String, Object> issueTokens(String username, String scope) throws Exception {
        MockHttpServletRequestBuilder request =
                post("/oauth2/token")
                        .with(httpBasic("test-client", "test-secret"))
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .accept(MediaType.APPLICATION_JSON)
                        .param("grant_type", "password")
                        .param("username", username)
                        .param("password", "AdminPassword1!");
        if (scope != null) {
            request.param("scope", scope);
        }
        MvcResult tokenResult =
                mockMvc.perform(request)
                        .andExpect(status().isOk())
                        .andExpect(jsonPath("$.access_token", not(emptyOrNullString())))
                        .andReturn();

        String responseContent = tokenResult.getResponse().getContentAsString();
        return objectMapper.readValue(responseContent, Map.class);
    }
}

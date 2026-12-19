package com.akbo.auth.api.security;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.emptyOrNullString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import com.akbo.auth.api.service.UserService;
import com.akbo.auth.dto.Role;
import com.akbo.auth.dto.UserDto;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Exercises the independent role model through the real security filter chain: no role implies
 * another, so each account holds exactly the rights of the roles assigned to it.
 */
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.MOCK,
        classes = com.akbo.auth.api.AuthApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(locations = "classpath:application-test.properties")
@DirtiesContext
class RoleModelIntegrationTest {

    private static final String PASSWORD = "AdminPassword1!";
    private static final String READER = "rolemodel-reader";
    private static final String EDITOR = "rolemodel-editor";
    private static final String READER_EDITOR = "rolemodel-reader-editor";
    private static final String ADMIN = "rolemodel-admin";

    @Autowired MockMvc mockMvc;
    @Autowired UserService userService;
    @Autowired ObjectMapper objectMapper;
    @Autowired JwtDecoder jwtDecoder;

    @BeforeEach
    void setUp() {
        createAccount(READER, Role.ROLE_USER);
        createAccount(EDITOR, Role.ROLE_EDITOR);
        createAccount(READER_EDITOR, Role.ROLE_USER, Role.ROLE_EDITOR);
        createAccount(ADMIN, Role.ROLE_ADMIN);
    }

    @Test
    void tokens_carryExactlyTheAssignedRoles() throws Exception {
        assertThat(tokenRoles(READER), contains("ROLE_USER"));
        assertThat(tokenRoles(EDITOR), contains("ROLE_EDITOR"));
        assertThat(tokenRoles(READER_EDITOR), contains("ROLE_EDITOR", "ROLE_USER"));
        assertThat(tokenRoles(ADMIN), contains("ROLE_ADMIN"));
    }

    @ParameterizedTest
    @ValueSource(strings = {READER, EDITOR, READER_EDITOR})
    void adminPaths_areRefusedWithoutAdminRole(final String username) throws Exception {
        String accessToken = issueAccessToken(username);

        mockMvc.perform(get("/admin/promotions").header("Authorization", bearer(accessToken)))
                .andExpect(status().isForbidden());
        mockMvc.perform(
                        post("/admin/promotions/{requestId}/approve", 1)
                                .header("Authorization", bearer(accessToken)))
                .andExpect(status().isForbidden());
        mockMvc.perform(
                        post("/admin/promotions/{requestId}/reject", 1)
                                .header("Authorization", bearer(accessToken)))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/admin/promotions").with(httpBasic(username, PASSWORD)))
                .andExpect(status().isForbidden());
    }

    @Test
    void adminPaths_areGrantedByAdminRoleAlone() throws Exception {
        mockMvc.perform(
                        get("/admin/promotions")
                                .header("Authorization", bearer(issueAccessToken(ADMIN))))
                .andExpect(status().isOk());
    }

    @Test
    void adminOnlyAccount_isNotTreatedAsEditor() throws Exception {
        String adminToken = issueAccessToken(ADMIN);

        // An admin does not already hold the editor role, so it has to request it like anyone else
        mockMvc.perform(
                        post("/user/role-requests")
                                .header("Authorization", bearer(adminToken))
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(roleRequestBody("ROLE_EDITOR")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username", equalTo(ADMIN)))
                .andExpect(jsonPath("$.status", equalTo("PENDING")));

        assertThat(tokenRoles(ADMIN), contains("ROLE_ADMIN"));
    }

    @Test
    void accountRecord_isReadableByItsOwner() throws Exception {
        mockMvc.perform(
                        get("/user/{username}", READER)
                                .header("Authorization", bearer(issueAccessToken(READER))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username", equalTo(READER)))
                .andExpect(jsonPath("$.roles", contains("ROLE_USER")))
                .andExpect(jsonPath("$.password").doesNotExist());

        mockMvc.perform(get("/user/{username}", READER).with(httpBasic(READER, PASSWORD)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username", equalTo(READER)));
    }

    @ParameterizedTest
    @ValueSource(strings = {READER, EDITOR, READER_EDITOR})
    void accountRecord_isHiddenFromOtherAccounts(final String username) throws Exception {
        String accessToken = issueAccessToken(username);

        mockMvc.perform(
                        get("/user/{username}", ADMIN)
                                .header("Authorization", bearer(accessToken))
                                .accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.username").doesNotExist())
                .andExpect(jsonPath("$.emailAddress").doesNotExist())
                .andExpect(jsonPath("$.data.stackTrace").doesNotExist());

        // Same answer for an account that does not exist, so usernames cannot be probed
        mockMvc.perform(
                        get("/user/{username}", "rolemodel-nobody")
                                .header("Authorization", bearer(accessToken))
                                .accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden());
    }

    @Test
    void accountRecord_isReadableByAdmin() throws Exception {
        mockMvc.perform(
                        get("/user/{username}", READER)
                                .header("Authorization", bearer(issueAccessToken(ADMIN))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username", equalTo(READER)))
                .andExpect(jsonPath("$.password").doesNotExist());
    }

    @Test
    void accountRecord_requiresAuthentication() throws Exception {
        mockMvc.perform(get("/user/{username}", READER)).andExpect(status().isUnauthorized());
    }

    @ParameterizedTest
    @ValueSource(strings = {"ROLE_ADMIN", "ROLE_USER", "ROLE_POWER_USER", "ROLE_UNKNOWN"})
    void roleRequest_forAnyRoleButEditor_isRejected(final String requestedRole) throws Exception {
        createAccount("rolemodel-asker", Role.ROLE_USER);

        mockMvc.perform(
                        post("/user/role-requests")
                                .header(
                                        "Authorization",
                                        bearer(issueAccessToken("rolemodel-asker")))
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(roleRequestBody(requestedRole)))
                .andExpect(status().isBadRequest());

        assertThat(tokenRoles("rolemodel-asker"), contains("ROLE_USER"));
    }

    @Test
    void approval_addsEditorRoleAndKeepsUserRole() throws Exception {
        createAccount("rolemodel-writer", Role.ROLE_USER);
        String writerToken = issueAccessToken("rolemodel-writer");
        String adminToken = issueAccessToken(ADMIN);
        long requestId = requestEditorRole(writerToken);

        approve(requestId, adminToken);
        assertThat(tokenRoles("rolemodel-writer"), contains("ROLE_EDITOR", "ROLE_USER"));

        // Approving again changes nothing
        approve(requestId, adminToken);
        assertThat(tokenRoles("rolemodel-writer"), contains("ROLE_EDITOR", "ROLE_USER"));

        // The approver gained nothing
        assertThat(tokenRoles(ADMIN), contains("ROLE_ADMIN"));

        // An account that already holds the role cannot ask for it again
        mockMvc.perform(
                        post("/user/role-requests")
                                .header("Authorization", bearer(writerToken))
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(roleRequestBody("ROLE_EDITOR")))
                .andExpect(status().isBadRequest());

        mockMvc.perform(get("/user/role-requests/me").header("Authorization", bearer(writerToken)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].status", equalTo("APPROVED")))
                .andExpect(jsonPath("$[0].requestedRole", equalTo("ROLE_EDITOR")));
    }

    @Test
    void rejection_leavesRolesUntouched() throws Exception {
        createAccount("rolemodel-declined", Role.ROLE_USER);
        long requestId = requestEditorRole(issueAccessToken("rolemodel-declined"));

        mockMvc.perform(
                        post("/admin/promotions/{requestId}/reject", requestId)
                                .header("Authorization", bearer(issueAccessToken(ADMIN)))
                                .contentType(MediaType.APPLICATION_JSON)
                                .content("{\"reason\":\"not yet\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status", equalTo("REJECTED")));

        assertThat(tokenRoles("rolemodel-declined"), contains("ROLE_USER"));

        // A rejected request cannot be approved afterwards
        mockMvc.perform(
                        post("/admin/promotions/{requestId}/approve", requestId)
                                .header("Authorization", bearer(issueAccessToken(ADMIN))))
                .andExpect(status().isBadRequest());
        assertThat(tokenRoles("rolemodel-declined"), contains("ROLE_USER"));
    }

    private void approve(final long requestId, final String adminToken) throws Exception {
        mockMvc.perform(
                        post("/admin/promotions/{requestId}/approve", requestId)
                                .header("Authorization", bearer(adminToken))
                                .contentType(MediaType.APPLICATION_JSON)
                                .content("{\"reason\":\"approved\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status", equalTo("APPROVED")))
                .andExpect(jsonPath("$.resolvedBy", equalTo(ADMIN)));
    }

    private long requestEditorRole(final String accessToken) throws Exception {
        MvcResult result =
                mockMvc.perform(
                                post("/user/role-requests")
                                        .header("Authorization", bearer(accessToken))
                                        .contentType(MediaType.APPLICATION_JSON)
                                        .content(roleRequestBody("ROLE_EDITOR")))
                        .andExpect(status().isOk())
                        .andExpect(jsonPath("$.status", equalTo("PENDING")))
                        .andReturn();
        Map<?, ?> body =
                objectMapper.readValue(result.getResponse().getContentAsString(), Map.class);
        return ((Number) body.get("id")).longValue();
    }

    private void createAccount(final String username, final Role... roles) {
        UserDto account = new UserDto();
        account.setUsername(username);
        account.setPassword(PASSWORD);
        account.setEmailAddress(username + "@example.com");
        account.setRoles(Set.of(roles));
        userService.createUser(account);
    }

    private List<String> tokenRoles(final String username) throws Exception {
        return jwtDecoder.decode(issueAccessToken(username)).getClaimAsStringList("roles");
    }

    private String issueAccessToken(final String username) throws Exception {
        MvcResult result =
                mockMvc.perform(
                                post("/oauth2/token")
                                        .with(httpBasic("test-client", "test-secret"))
                                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                        .accept(MediaType.APPLICATION_JSON)
                                        .param("grant_type", "password")
                                        .param("username", username)
                                        .param("password", PASSWORD)
                                        .param("scope", "read"))
                        .andExpect(status().isOk())
                        .andExpect(jsonPath("$.access_token", not(emptyOrNullString())))
                        .andReturn();
        Map<?, ?> body =
                objectMapper.readValue(result.getResponse().getContentAsString(), Map.class);
        return (String) body.get("access_token");
    }

    private static String roleRequestBody(final String requestedRole) {
        return "{\"requestedRole\":\"" + requestedRole + "\",\"evidence\":\"I write novels.\"}";
    }

    private static String bearer(final String accessToken) {
        return "Bearer " + accessToken;
    }
}

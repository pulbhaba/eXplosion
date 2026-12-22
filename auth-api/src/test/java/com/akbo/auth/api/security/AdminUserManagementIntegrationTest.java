package com.akbo.auth.api.security;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.emptyOrNullString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.lessThan;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import com.akbo.auth.api.service.AdminUserService;
import com.akbo.auth.api.service.UserService;
import com.akbo.auth.dao.entity.User;
import com.akbo.auth.dao.repository.RoleUpdateRequestRepository;
import com.akbo.auth.dao.repository.UserRepository;
import com.akbo.auth.dto.Role;
import com.akbo.auth.dto.UserDto;
import com.akbo.auth.exception.ConflictException;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.persistence.EntityManagerFactory;
import org.hibernate.SessionFactory;
import org.hibernate.stat.Statistics;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

/** Exercises the admin user-management API through the real security filter chain. */
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.MOCK,
        classes = com.akbo.auth.api.AuthApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(locations = "classpath:application-test.properties")
@DirtiesContext
class AdminUserManagementIntegrationTest {

    private static final String PASSWORD = "AdminPassword1!";
    private static final String ADMIN = "usermgmt-admin";
    private static final String READER = "usermgmt-reader";
    private static final String EDITOR = "usermgmt-editor";

    @Autowired MockMvc mockMvc;
    @Autowired UserService userService;
    @Autowired AdminUserService adminUserService;
    @Autowired ObjectMapper objectMapper;
    @Autowired JwtDecoder jwtDecoder;
    @Autowired UserRepository userRepository;
    @Autowired EntityManagerFactory entityManagerFactory;
    @Autowired RoleUpdateRequestRepository roleUpdateRequestRepository;

    @BeforeEach
    void setUp() {
        // Start from a known set of accounts so the administrator count is exact
        roleUpdateRequestRepository.deleteAll();
        userRepository.deleteAll();
        createAccount(ADMIN, Role.ROLE_ADMIN);
        createAccount(READER, Role.ROLE_USER);
        createAccount(EDITOR, Role.ROLE_EDITOR);
    }

    @ParameterizedTest
    @ValueSource(strings = {READER, EDITOR})
    void userManagement_isRefusedWithoutAdminRole(final String username) throws Exception {
        String token = issueAccessToken(username);

        for (MockHttpServletRequestBuilder request : everyEndpoint()) {
            mockMvc.perform(request.header("Authorization", bearer(token)))
                    .andExpect(status().isForbidden());
        }

        expectUnchanged();
    }

    @Test
    void userManagement_requiresAuthentication() throws Exception {
        for (MockHttpServletRequestBuilder request : everyEndpoint()) {
            mockMvc.perform(request).andExpect(status().isUnauthorized());
        }

        expectUnchanged();
    }

    @Test
    void userManagement_refusesBasicCredentials() throws Exception {
        for (MockHttpServletRequestBuilder request : everyEndpoint()) {
            mockMvc.perform(request.with(httpBasic(ADMIN, PASSWORD)))
                    .andExpect(status().isUnauthorized());
        }

        expectUnchanged();
    }

    @Test
    void userManagement_refusesHostedLoginSession() throws Exception {
        MockHttpSession adminSession = signInThroughLoginForm(ADMIN);

        for (MockHttpServletRequestBuilder request : everyEndpoint()) {
            mockMvc.perform(request.session(adminSession)).andExpect(status().isUnauthorized());
        }

        expectUnchanged();
    }

    @Test
    void list_returnsAccountsInUsernameOrderWithoutSecrets() throws Exception {
        mockMvc.perform(get("/admin/users").header("Authorization", bearer(adminToken())))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.total", equalTo(3)))
                .andExpect(jsonPath("$.page", equalTo(0)))
                .andExpect(jsonPath("$.size", equalTo(20)))
                .andExpect(jsonPath("$.items[*].username", contains(ADMIN, EDITOR, READER)))
                .andExpect(jsonPath("$.items[0].id").isNumber())
                .andExpect(jsonPath("$.items[0].emailAddress", equalTo(ADMIN + "@example.com")))
                .andExpect(jsonPath("$.items[0].roles", contains("ROLE_ADMIN")))
                .andExpect(jsonPath("$.items[0].enabled", equalTo(true)))
                .andExpect(jsonPath("$.items[0].locked", equalTo(false)))
                .andExpect(jsonPath("$.items[0].mfaEnabled", equalTo(false)))
                .andExpect(jsonPath("$.items[0].createdTime", not(emptyOrNullString())))
                .andExpect(jsonPath("$.items[0].password").doesNotExist())
                .andExpect(jsonPath("$.items[0].authorities").doesNotExist());
    }

    @Test
    void list_searchesUsernameEmailNamesAndDisplayNameIgnoringCase() throws Exception {
        User named = userRepository.findByUsername(READER).orElseThrow();
        named.setFirstName("Marguerite");
        named.setLastName("Yourcenar");
        named.setEmailAddress("Hadrian@Example.org");
        named.setDisplayName("Memoirs Author");
        userRepository.save(named);
        String token = adminToken();

        expectUsernames(token, "query=MEMOIRS", READER);
        mockMvc.perform(
                        get("/admin/users/{username}", READER)
                                .header("Authorization", bearer(token)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.displayName", equalTo("Memoirs Author")));

        expectUsernames(token, "query=USERMGMT-ED", EDITOR);
        expectUsernames(token, "query=hadrian@example.ORG", READER);
        expectUsernames(token, "query=marGUE", READER);
        expectUsernames(token, "query=yourcenar", READER);
        expectUsernames(token, "query=usermgmt", ADMIN, EDITOR, READER);
        expectUsernames(token, "query=no-such-account");
    }

    @Test
    void list_treatsLikeWildcardsInTheQueryLiterally() throws Exception {
        createAccount("usermgmt_under", Role.ROLE_USER);
        String token = adminToken();

        // Passed as parameters so the characters reach the controller exactly as written
        expectQueryMatches(token, "mgmt_", "usermgmt_under");
        expectQueryMatches(token, "_", "usermgmt_under");
        expectQueryMatches(token, "%");
        expectQueryMatches(token, "usermgmt%under");
        expectQueryMatches(token, "!");
    }

    @Test
    void list_loadsRolesWithoutOneQueryPerAccount() throws Exception {
        for (int index = 0; index < 30; index++) {
            createAccount("usermgmt-bulk-" + index, Role.ROLE_USER, Role.ROLE_EDITOR);
        }
        String token = adminToken();
        Statistics statistics = entityManagerFactory.unwrap(SessionFactory.class).getStatistics();
        statistics.setStatisticsEnabled(true);
        try {
            long smallPage = statementsFor(statistics, token, 3);
            long largePage = statementsFor(statistics, token, 33);

            // Eleven times the accounts must not cost a statement per account
            assertThat(largePage - smallPage, lessThan(5L));
        } finally {
            statistics.setStatisticsEnabled(false);
        }
    }

    @Test
    void list_filtersByRoleAndEnabledState() throws Exception {
        createAccount("usermgmt-both", Role.ROLE_USER, Role.ROLE_EDITOR);
        String token = adminToken();
        setEnabled(token, EDITOR, false).andExpect(status().isOk());

        expectUsernames(token, "role=ROLE_EDITOR", "usermgmt-both", EDITOR);
        expectUsernames(token, "role=ROLE_USER", "usermgmt-both", READER);
        expectUsernames(token, "role=ROLE_ADMIN", ADMIN);
        expectUsernames(token, "enabled=false", EDITOR);
        expectUsernames(token, "enabled=true", ADMIN, "usermgmt-both", READER);
        expectUsernames(token, "role=ROLE_EDITOR&enabled=true", "usermgmt-both");
        expectUsernames(token, "role=ROLE_EDITOR&enabled=true&query=READER");
    }

    @Test
    void list_pagesThroughEveryAccountOnce() throws Exception {
        String token = adminToken();

        mockMvc.perform(get("/admin/users?page=0&size=2").header("Authorization", bearer(token)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.total", equalTo(3)))
                .andExpect(jsonPath("$.page", equalTo(0)))
                .andExpect(jsonPath("$.size", equalTo(2)))
                .andExpect(jsonPath("$.items[*].username", contains(ADMIN, EDITOR)));
        mockMvc.perform(get("/admin/users?page=1&size=2").header("Authorization", bearer(token)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.total", equalTo(3)))
                .andExpect(jsonPath("$.page", equalTo(1)))
                .andExpect(jsonPath("$.items[*].username", contains(READER)));
        mockMvc.perform(get("/admin/users?page=2&size=2").header("Authorization", bearer(token)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.total", equalTo(3)))
                .andExpect(jsonPath("$.items", hasSize(0)));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "page=-1",
                "size=0",
                "size=101",
                "page=21474837&size=100",
                "page=2147483647&size=2",
                "page=abc",
                "enabled=maybe",
                "role=ROLE_POWER_USER",
                "role=editor"
            })
    void list_rejectsInvalidParameters(final String queryString) throws Exception {
        mockMvc.perform(
                        get("/admin/users?" + queryString)
                                .header("Authorization", bearer(adminToken())))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.statusCode", equalTo(400)))
                .andExpect(jsonPath("$.data.error", not(emptyOrNullString())));
    }

    @Test
    void getUser_returnsOneAccount() throws Exception {
        mockMvc.perform(
                        get("/admin/users/{username}", READER)
                                .header("Authorization", bearer(adminToken())))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username", equalTo(READER)))
                .andExpect(jsonPath("$.roles", contains("ROLE_USER")))
                .andExpect(jsonPath("$.enabled", equalTo(true)))
                .andExpect(jsonPath("$.mfaEnabled", equalTo(false)))
                .andExpect(jsonPath("$.password").doesNotExist());
    }

    @Test
    void unknownAccount_isNotFoundOnEveryAccountEndpoint() throws Exception {
        String token = adminToken();
        String nobody = "usermgmt-nobody";

        for (MockHttpServletRequestBuilder request :
                List.of(
                        get("/admin/users/{username}", nobody),
                        put("/admin/users/{username}/roles/ROLE_EDITOR", nobody),
                        delete("/admin/users/{username}/roles/ROLE_EDITOR", nobody),
                        delete("/admin/users/{username}/mfa", nobody),
                        put("/admin/users/{username}/enabled", nobody)
                                .contentType(MediaType.APPLICATION_JSON)
                                .content("{\"enabled\":false}"))) {
            mockMvc.perform(request.header("Authorization", bearer(token)))
                    .andExpect(status().isNotFound())
                    .andExpect(jsonPath("$.statusCode", equalTo(404)))
                    .andExpect(jsonPath("$.data.error", not(emptyOrNullString())));
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"ROLE_USER", "ROLE_EDITOR", "ROLE_ADMIN"})
    void grantAndRevoke_workForEachRoleAndAreIdempotent(final String role) throws Exception {
        createAccount("usermgmt-blank");
        String token = adminToken();

        for (int attempt = 0; attempt < 2; attempt++) {
            mockMvc.perform(
                            put("/admin/users/{username}/roles/{role}", "usermgmt-blank", role)
                                    .header("Authorization", bearer(token)))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.username", equalTo("usermgmt-blank")))
                    .andExpect(jsonPath("$.roles", contains(role)));
        }
        assertThat(tokenRoles("usermgmt-blank"), contains(role));

        for (int attempt = 0; attempt < 2; attempt++) {
            mockMvc.perform(
                            delete("/admin/users/{username}/roles/{role}", "usermgmt-blank", role)
                                    .header("Authorization", bearer(token)))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.roles", hasSize(0)));
        }
        assertThat(storedRoles("usermgmt-blank"), hasSize(0));
    }

    @Test
    void grant_keepsTheRolesTheAccountAlreadyHolds() throws Exception {
        mockMvc.perform(
                        put("/admin/users/{username}/roles/ROLE_EDITOR", READER)
                                .header("Authorization", bearer(adminToken())))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.roles", contains("ROLE_EDITOR", "ROLE_USER")));

        // The acting administrator gained nothing
        assertThat(tokenRoles(ADMIN), contains("ROLE_ADMIN"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"ROLE_POWER_USER", "ROLE_UNKNOWN", "editor", "role_editor"})
    void grantAndRevoke_rejectUnsupportedRoles(final String role) throws Exception {
        String token = adminToken();

        mockMvc.perform(
                        put("/admin/users/{username}/roles/{role}", READER, role)
                                .header("Authorization", bearer(token)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.statusCode", equalTo(400)))
                .andExpect(jsonPath("$.data.error", containsString("ROLE_USER")));
        mockMvc.perform(
                        delete("/admin/users/{username}/roles/{role}", READER, role)
                                .header("Authorization", bearer(token)))
                .andExpect(status().isBadRequest());

        assertThat(storedRoles(READER), contains(Role.ROLE_USER));
    }

    @Test
    void lastAdmin_cannotLoseAdminRole() throws Exception {
        mockMvc.perform(
                        delete("/admin/users/{username}/roles/ROLE_ADMIN", ADMIN)
                                .header("Authorization", bearer(adminToken())))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.statusCode", equalTo(409)))
                .andExpect(jsonPath("$.data.error", containsString("last enabled administrator")));

        assertThat(storedRoles(ADMIN), contains(Role.ROLE_ADMIN));
    }

    @Test
    void lastAdmin_cannotBeDisabled() throws Exception {
        setEnabled(adminToken(), ADMIN, false)
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.statusCode", equalTo(409)))
                .andExpect(jsonPath("$.data.error", containsString("last enabled administrator")));

        assertThat(userRepository.findByUsername(ADMIN).orElseThrow().isEnabled(), equalTo(true));
    }

    @Test
    void lastAdmin_isProtectedFromAnotherAdministratorToo() throws Exception {
        createAccount("usermgmt-admin2", Role.ROLE_ADMIN);
        String secondAdminToken = issueAccessToken("usermgmt-admin2");

        // With two administrators either may go
        setEnabled(secondAdminToken, "usermgmt-admin2", false).andExpect(status().isOk());

        // The disabled administrator's token is still within its lifetime, but the only enabled
        // administrator left is protected from it
        mockMvc.perform(
                        delete("/admin/users/{username}/roles/ROLE_ADMIN", ADMIN)
                                .header("Authorization", bearer(secondAdminToken)))
                .andExpect(status().isConflict());
        setEnabled(secondAdminToken, ADMIN, false).andExpect(status().isConflict());

        // A disabled administrator does not count, so its role can still be removed
        mockMvc.perform(
                        delete("/admin/users/{username}/roles/ROLE_ADMIN", "usermgmt-admin2")
                                .header("Authorization", bearer(adminToken())))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.roles", hasSize(0)));
    }

    @Test
    void adminRole_canBeRevokedWhileAnotherEnabledAdministratorRemains() throws Exception {
        createAccount("usermgmt-admin2", Role.ROLE_ADMIN);

        mockMvc.perform(
                        delete("/admin/users/{username}/roles/ROLE_ADMIN", ADMIN)
                                .header("Authorization", bearer(adminToken())))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.roles", hasSize(0)));

        // The remaining administrator is now the last one
        mockMvc.perform(
                        delete("/admin/users/{username}/roles/ROLE_ADMIN", "usermgmt-admin2")
                                .header(
                                        "Authorization",
                                        bearer(issueAccessToken("usermgmt-admin2"))))
                .andExpect(status().isConflict());
    }

    @Test
    void concurrentRevocations_neverRemoveBothRemainingAdministrators() throws Exception {
        createAccount("usermgmt-admin2", Role.ROLE_ADMIN);
        CountDownLatch start = new CountDownLatch(1);
        ExecutorService executor = Executors.newFixedThreadPool(2);
        try {
            Future<Boolean> first = executor.submit(revokeAdminRole(start, ADMIN));
            Future<Boolean> second = executor.submit(revokeAdminRole(start, "usermgmt-admin2"));
            start.countDown();

            int revoked = 0;
            revoked += first.get(30, TimeUnit.SECONDS) ? 1 : 0;
            revoked += second.get(30, TimeUnit.SECONDS) ? 1 : 0;

            assertThat(revoked, equalTo(1));
            assertThat(
                    storedRoles(ADMIN).size() + storedRoles("usermgmt-admin2").size(), equalTo(1));
        } finally {
            executor.shutdownNow();
        }
    }

    @Test
    void setEnabled_requiresABooleanBody() throws Exception {
        String token = adminToken();

        for (String body :
                List.of(
                        "{}",
                        "{\"enabled\":null}",
                        "{\"enabled\":\"sometimes\"}",
                        "{\"enabled\":\"false\"}",
                        "{\"enabled\":\"true\"}",
                        "{\"enabled\":0}",
                        "{\"enabled\":1}",
                        "[false]",
                        "false")) {
            mockMvc.perform(
                            put("/admin/users/{username}/enabled", READER)
                                    .header("Authorization", bearer(token))
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(body))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.statusCode", equalTo(400)));
        }
        mockMvc.perform(
                        put("/admin/users/{username}/enabled", READER)
                                .header("Authorization", bearer(token))
                                .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isBadRequest());

        assertThat(userRepository.findByUsername(READER).orElseThrow().isEnabled(), equalTo(true));
    }

    @Test
    void disabledAccount_cannotRefreshOrSignIn_untilEnabledAgain() throws Exception {
        Map<String, Object> tokens = issueTokens(READER);
        String token = adminToken();

        setEnabled(token, READER, false)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username", equalTo(READER)))
                .andExpect(jsonPath("$.enabled", equalTo(false)));
        // Disabling twice changes nothing
        setEnabled(token, READER, false)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enabled", equalTo(false)));

        tokenRequest("refresh_token")
                .perform("refresh_token", (String) tokens.get("refresh_token"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error", equalTo("invalid_grant")))
                .andExpect(jsonPath("$.access_token").doesNotExist());
        passwordGrant(READER)
                .andExpect(status().is4xxClientError())
                .andExpect(jsonPath("$.access_token").doesNotExist());

        setEnabled(token, READER, true)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enabled", equalTo(true)));
        assertThat(tokenRoles(READER), contains("ROLE_USER"));
    }

    @Test
    void grantedEditorRole_appearsInTheNextRefreshedToken() throws Exception {
        Map<String, Object> tokens = issueTokens(READER);
        assertThat(rolesOf((String) tokens.get("access_token")), contains("ROLE_USER"));

        mockMvc.perform(
                        put("/admin/users/{username}/roles/ROLE_EDITOR", READER)
                                .header("Authorization", bearer(adminToken())))
                .andExpect(status().isOk());

        Map<String, Object> refreshed = refresh((String) tokens.get("refresh_token"));
        assertThat(
                rolesOf((String) refreshed.get("access_token")),
                contains("ROLE_EDITOR", "ROLE_USER"));

        mockMvc.perform(
                        delete("/admin/users/{username}/roles/ROLE_EDITOR", READER)
                                .header("Authorization", bearer(adminToken())))
                .andExpect(status().isOk());

        Map<String, Object> refreshedAgain = refresh((String) refreshed.get("refresh_token"));
        assertThat(rolesOf((String) refreshedAgain.get("access_token")), contains("ROLE_USER"));
    }

    @Test
    void grant_resolvesThePendingRoleRequest_andRevokeAllowsANewOne() throws Exception {
        String readerToken = issueAccessToken(READER);
        String token = adminToken();
        long requestId = requestEditorRole(readerToken);

        mockMvc.perform(
                        put("/admin/users/{username}/roles/ROLE_EDITOR", READER)
                                .header("Authorization", bearer(token)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.roles", contains("ROLE_EDITOR", "ROLE_USER")));

        mockMvc.perform(get("/user/role-requests/me").header("Authorization", bearer(readerToken)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(1)))
                .andExpect(jsonPath("$[0].id", equalTo((int) requestId)))
                .andExpect(jsonPath("$[0].status", equalTo("APPROVED")))
                .andExpect(jsonPath("$[0].resolvedBy", equalTo(ADMIN)))
                .andExpect(jsonPath("$[0].resolvedAt", not(emptyOrNullString())));
        mockMvc.perform(
                        get("/admin/promotions?status=PENDING")
                                .header("Authorization", bearer(token)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(0)));

        // While the account holds the role it cannot ask for it again
        mockMvc.perform(
                        post("/user/role-requests")
                                .header("Authorization", bearer(readerToken))
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(roleRequestBody()))
                .andExpect(status().isBadRequest());

        mockMvc.perform(
                        delete("/admin/users/{username}/roles/ROLE_EDITOR", READER)
                                .header("Authorization", bearer(token)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.roles", contains("ROLE_USER")));

        // Once the role is revoked a new request is accepted and can be approved as usual
        long secondRequestId = requestEditorRole(readerToken);
        mockMvc.perform(
                        post("/admin/promotions/{requestId}/approve", secondRequestId)
                                .header("Authorization", bearer(token)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status", equalTo("APPROVED")));
        assertThat(tokenRoles(READER), contains("ROLE_EDITOR", "ROLE_USER"));
    }

    @Test
    void grant_ofAnotherRole_leavesThePendingEditorRequestOpen() throws Exception {
        long requestId = requestEditorRole(issueAccessToken(READER));

        mockMvc.perform(
                        put("/admin/users/{username}/roles/ROLE_ADMIN", READER)
                                .header("Authorization", bearer(adminToken())))
                .andExpect(status().isOk());

        assertThat(
                roleUpdateRequestRepository.findById(requestId).orElseThrow().getStatus().name(),
                equalTo("PENDING"));
    }

    private Callable<Boolean> revokeAdminRole(final CountDownLatch start, final String username) {
        return () -> {
            start.await();
            try {
                adminUserService.revokeRole("usermgmt-test", username, "ROLE_ADMIN");
                return true;
            } catch (ConflictException e) {
                return false;
            }
        };
    }

    /** One request for each endpoint, aimed at accounts whose state the caller could change. */
    private List<MockHttpServletRequestBuilder> everyEndpoint() {
        return List.of(
                get("/admin/users"),
                get("/admin/users/{username}", READER),
                put("/admin/users/{username}/roles/ROLE_ADMIN", READER),
                delete("/admin/users/{username}/roles/ROLE_USER", READER),
                delete("/admin/users/{username}/mfa", READER),
                put("/admin/users/{username}/enabled", EDITOR)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"enabled\":false}"));
    }

    private void expectUnchanged() {
        assertThat(storedRoles(READER), contains(Role.ROLE_USER));
        assertThat(userRepository.findByUsername(EDITOR).orElseThrow().isEnabled(), equalTo(true));
    }

    private long statementsFor(final Statistics statistics, final String token, final int size)
            throws Exception {
        statistics.clear();
        mockMvc.perform(
                        get("/admin/users")
                                .param("size", String.valueOf(size))
                                .header("Authorization", bearer(token)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.items", hasSize(size)))
                .andExpect(jsonPath("$.items[0].roles", not(hasSize(0))));
        return statistics.getPrepareStatementCount();
    }

    private void expectQueryMatches(
            final String token, final String query, final String... usernames) throws Exception {
        mockMvc.perform(
                        get("/admin/users")
                                .param("query", query)
                                .header("Authorization", bearer(token)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.total", equalTo(usernames.length)))
                .andExpect(jsonPath("$.items[*].username", equalTo(List.of(usernames))));
    }

    private void expectUsernames(
            final String token, final String queryString, final String... usernames)
            throws Exception {
        mockMvc.perform(get("/admin/users?" + queryString).header("Authorization", bearer(token)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.total", equalTo(usernames.length)))
                .andExpect(jsonPath("$.items[*].username", equalTo(List.of(usernames))));
    }

    private ResultActions setEnabled(
            final String token, final String username, final boolean enabled) throws Exception {
        return mockMvc.perform(
                put("/admin/users/{username}/enabled", username)
                        .header("Authorization", bearer(token))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"enabled\":" + enabled + "}"));
    }

    private List<String> storedRoles(final String username) {
        return userRepository.findByUsername(username).orElseThrow().getAuthorities().stream()
                .map(authority -> authority.getRole())
                .sorted()
                .toList();
    }

    private MockHttpSession signInThroughLoginForm(final String username) throws Exception {
        MvcResult result =
                mockMvc.perform(
                                post("/login")
                                        .with(csrf())
                                        .param("username", username)
                                        .param("password", PASSWORD))
                        .andExpect(status().is3xxRedirection())
                        .andExpect(authenticated().withUsername(username))
                        .andReturn();
        return (MockHttpSession) result.getRequest().getSession(false);
    }

    private long requestEditorRole(final String accessToken) throws Exception {
        MvcResult result =
                mockMvc.perform(
                                post("/user/role-requests")
                                        .header("Authorization", bearer(accessToken))
                                        .contentType(MediaType.APPLICATION_JSON)
                                        .content(roleRequestBody()))
                        .andExpect(status().isOk())
                        .andExpect(jsonPath("$.status", equalTo("PENDING")))
                        .andReturn();
        Map<?, ?> body =
                objectMapper.readValue(result.getResponse().getContentAsString(), Map.class);
        return ((Number) body.get("id")).longValue();
    }

    private void createAccount(final String username, final String... roles) {
        UserDto account = new UserDto();
        account.setUsername(username);
        account.setPassword(PASSWORD);
        account.setEmailAddress(username + "@example.com");
        account.setRoles(Set.of(roles));
        userService.createUser(account);
    }

    private String adminToken() throws Exception {
        return issueAccessToken(ADMIN);
    }

    private List<String> tokenRoles(final String username) throws Exception {
        return rolesOf(issueAccessToken(username));
    }

    private List<String> rolesOf(final String accessToken) {
        return jwtDecoder.decode(accessToken).getClaimAsStringList("roles");
    }

    private String issueAccessToken(final String username) throws Exception {
        return (String) issueTokens(username).get("access_token");
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> issueTokens(final String username) throws Exception {
        MvcResult result =
                passwordGrant(username)
                        .andExpect(status().isOk())
                        .andExpect(jsonPath("$.access_token", not(emptyOrNullString())))
                        .andReturn();
        return objectMapper.readValue(result.getResponse().getContentAsString(), Map.class);
    }

    private ResultActions passwordGrant(final String username) throws Exception {
        return mockMvc.perform(
                post("/oauth2/token")
                        .with(httpBasic("test-client", "test-secret"))
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .accept(MediaType.APPLICATION_JSON)
                        .param("grant_type", "password")
                        .param("username", username)
                        .param("password", PASSWORD)
                        .param("scope", "read"));
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> refresh(final String refreshToken) throws Exception {
        MvcResult result =
                tokenRequest("refresh_token")
                        .perform("refresh_token", refreshToken)
                        .andExpect(status().isOk())
                        .andExpect(jsonPath("$.access_token", not(emptyOrNullString())))
                        .andReturn();
        return objectMapper.readValue(result.getResponse().getContentAsString(), Map.class);
    }

    private TokenRequest tokenRequest(final String grantType) {
        return (name, value) ->
                mockMvc.perform(
                        post("/oauth2/token")
                                .with(httpBasic("test-client", "test-secret"))
                                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                .accept(MediaType.APPLICATION_JSON)
                                .param("grant_type", grantType)
                                .param(name, value));
    }

    private interface TokenRequest {
        ResultActions perform(String name, String value) throws Exception;
    }

    private static String roleRequestBody() {
        return "{\"requestedRole\":\"ROLE_EDITOR\",\"evidence\":\"I write novels.\"}";
    }

    private static String bearer(final String accessToken) {
        return "Bearer " + accessToken;
    }
}

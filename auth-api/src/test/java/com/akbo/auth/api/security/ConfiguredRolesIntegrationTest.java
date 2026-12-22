package com.akbo.auth.api.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import com.akbo.auth.api.config.RoleCatalog;
import com.akbo.auth.api.config.RoleCatalog.RoleDefinition;
import com.akbo.auth.api.service.UserService;
import com.akbo.auth.dao.entity.UserRole;
import com.akbo.auth.dao.repository.UserRepository;
import com.akbo.auth.dto.UserDto;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Roles configured without the {@code albedo} profile: the core roles plus {@code ROLE_REVIEWER}
 * (requestable) and {@code ROLE_AUDITOR} (neither requestable nor assignable). The Albedo roles do
 * not exist here.
 */
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.MOCK,
        classes = com.akbo.auth.api.AuthApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(
        locations = "classpath:application-test.properties",
        properties = {
            "spring.profiles.active=default",
            "spring.datasource.url=jdbc:h2:mem:configured-roles-db;DB_CLOSE_DELAY=-1;MODE=MYSQL",
            "app.auth.clients[0].client-id=test-client",
            "app.auth.clients[0].secret=test-secret",
            "app.auth.clients[0].grant-types=password",
            "app.auth.clients[0].scopes=read",
            "app.auth.roles[0].name=ROLE_REVIEWER",
            "app.auth.roles[0].description=Reviews submissions",
            "app.auth.roles[0].requestable=true",
            "app.auth.roles[1].name=ROLE_AUDITOR",
            "app.auth.roles[1].description=Reads audit trails",
            "app.auth.roles[1].assignable=false"
        })
@DirtiesContext
class ConfiguredRolesIntegrationTest {

    private static final String PASSWORD = "AdminPassword1!";
    private static final String ADMIN = "configroles-admin";

    @Autowired MockMvc mockMvc;
    @Autowired ObjectMapper objectMapper;
    @Autowired UserService userService;
    @Autowired UserRepository userRepository;
    @Autowired RoleCatalog roleCatalog;
    @Autowired JdbcTemplate jdbcTemplate;
    @Autowired PasswordEncoder passwordEncoder;

    @Test
    void catalog_hasTheCoreRolesAndTheConfiguredOnes() {
        assertThat(roleCatalog.all())
                .extracting(RoleDefinition::name)
                .containsExactly("ROLE_ADMIN", "ROLE_USER", "ROLE_REVIEWER", "ROLE_AUDITOR");
        assertThat(roleCatalog.require("ROLE_REVIEWER").description())
                .isEqualTo("Reviews submissions");
        assertThat(roleCatalog.isDefined("ROLE_EDITOR")).isFalse();
        assertThat(roleCatalog.isDefined("ROLE_POWER_USER")).isFalse();
    }

    @Test
    void adminAssignment_usesTheConfiguredRoles() throws Exception {
        createAccount(ADMIN, "ROLE_ADMIN");
        createAccount("configroles-assign", "ROLE_USER");
        String token = token(ADMIN);

        mockMvc.perform(
                        put("/admin/users/{u}/roles/ROLE_REVIEWER", "configroles-assign")
                                .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.roles[0]", equalTo("ROLE_REVIEWER")));
        assertThat(token("configroles-assign")).isNotBlank();

        mockMvc.perform(
                        delete("/admin/users/{u}/roles/ROLE_REVIEWER", "configroles-assign")
                                .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.roles[0]", equalTo("ROLE_USER")));

        // Roles that are not configured, or configured as not assignable, are a 400
        for (String role : List.of("ROLE_EDITOR", "ROLE_POWER_USER", "ROLE_AUDITOR")) {
            mockMvc.perform(
                            put("/admin/users/{u}/roles/{r}", "configroles-assign", role)
                                    .header("Authorization", "Bearer " + token))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.data.error", containsString(role)));
        }
    }

    @Test
    void roleRequests_followTheConfiguredRequestableRoles() throws Exception {
        createAccount(ADMIN, "ROLE_ADMIN");
        createAccount("configroles-asker", "ROLE_USER");
        String adminToken = token(ADMIN);
        String askerToken = token("configroles-asker");

        MvcResult created =
                mockMvc.perform(
                                post("/user/role-requests")
                                        .header("Authorization", "Bearer " + askerToken)
                                        .contentType(MediaType.APPLICATION_JSON)
                                        .content(
                                                "{\"requestedRole\":\"ROLE_REVIEWER\","
                                                        + "\"evidence\":\"I review.\"}"))
                        .andExpect(status().isOk())
                        .andExpect(jsonPath("$.requestedRole", equalTo("ROLE_REVIEWER")))
                        .andExpect(jsonPath("$.status", equalTo("PENDING")))
                        .andReturn();
        long id =
                ((Number)
                                objectMapper
                                        .readValue(
                                                created.getResponse().getContentAsString(),
                                                Map.class)
                                        .get("id"))
                        .longValue();

        mockMvc.perform(
                        post("/admin/promotions/{id}/approve", id)
                                .header("Authorization", "Bearer " + adminToken)
                                .contentType(MediaType.APPLICATION_JSON)
                                .content("{\"reason\":\"ok\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status", equalTo("APPROVED")));
        assertThat(
                        userRepository
                                .findByUsername("configroles-asker")
                                .orElseThrow()
                                .getAuthorities()
                                .stream()
                                .map(UserRole::getRole)
                                .toList())
                .containsExactlyInAnyOrder("ROLE_USER", "ROLE_REVIEWER");

        // Not requestable: unconfigured, not flagged requestable, or a core role
        for (String role : List.of("ROLE_EDITOR", "ROLE_AUDITOR", "ROLE_ADMIN", "ROLE_NOPE")) {
            mockMvc.perform(
                            post("/user/role-requests")
                                    .header("Authorization", "Bearer " + askerToken)
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content("{\"requestedRole\":\"" + role + "\"}"))
                    .andExpect(status().isBadRequest());
        }
    }

    @Test
    void registrationAndCreateUser_refuseUndefinedRoles() {
        UserDto account = new UserDto();
        account.setUsername("configroles-bad");
        account.setPassword(PASSWORD);
        account.setEmailAddress("configroles-bad@example.com");
        account.setRoles(Set.of("ROLE_EDITOR"));

        org.junit.jupiter.api.Assertions.assertThrows(
                com.akbo.auth.exception.BadRequestException.class,
                () -> userService.createUser(account));
        assertThat(userRepository.findByUsername("configroles-bad")).isEmpty();
    }

    private void createAccount(final String username, final String role) {
        if (userRepository.findByUsername(username).isPresent()) {
            return;
        }
        UserDto account = new UserDto();
        account.setUsername(username);
        account.setPassword(PASSWORD);
        account.setEmailAddress(username + "@example.com");
        account.setRoles(Set.of(role));
        userService.createUser(account);
    }

    private String token(final String username) throws Exception {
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
                        .andReturn();
        return (String)
                objectMapper
                        .readValue(result.getResponse().getContentAsString(), Map.class)
                        .get("access_token");
    }
}

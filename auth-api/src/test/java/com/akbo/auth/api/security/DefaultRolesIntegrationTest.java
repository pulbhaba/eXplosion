package com.akbo.auth.api.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import com.akbo.auth.api.config.RoleCatalog;
import com.akbo.auth.api.config.RoleCatalog.RoleDefinition;
import com.akbo.auth.api.service.UserService;
import com.akbo.auth.dto.UserDto;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.util.Map;
import java.util.Set;

/** Without the {@code albedo} profile and without configured roles only the core roles exist. */
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.MOCK,
        classes = com.akbo.auth.api.AuthApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(
        locations = "classpath:application-test.properties",
        properties = {
            "spring.profiles.active=default",
            "spring.datasource.url=jdbc:h2:mem:default-roles-db;DB_CLOSE_DELAY=-1;MODE=MYSQL",
            "app.auth.clients[0].client-id=test-client",
            "app.auth.clients[0].secret=test-secret",
            "app.auth.clients[0].grant-types=password",
            "app.auth.clients[0].scopes=read"
        })
@DirtiesContext
class DefaultRolesIntegrationTest {

    private static final String PASSWORD = "AdminPassword1!";

    @Autowired MockMvc mockMvc;
    @Autowired ObjectMapper objectMapper;
    @Autowired UserService userService;
    @Autowired RoleCatalog roleCatalog;

    @Test
    void onlyAdminAndUserExist() {
        assertThat(roleCatalog.all())
                .extracting(RoleDefinition::name)
                .containsExactly("ROLE_ADMIN", "ROLE_USER");
    }

    @Test
    void editorIsRejectedForAssignmentAndRequests() throws Exception {
        create("defaultroles-admin", "ROLE_ADMIN");
        create("defaultroles-user", "ROLE_USER");
        String adminToken = token("defaultroles-admin");
        String userToken = token("defaultroles-user");

        for (String role : new String[] {"ROLE_EDITOR", "ROLE_POWER_USER"}) {
            mockMvc.perform(
                            put("/admin/users/defaultroles-user/roles/" + role)
                                    .header("Authorization", "Bearer " + adminToken))
                    .andExpect(status().isBadRequest());
            mockMvc.perform(
                            post("/user/role-requests")
                                    .header("Authorization", "Bearer " + userToken)
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content("{\"requestedRole\":\"" + role + "\"}"))
                    .andExpect(status().isBadRequest());
        }
    }

    private void create(final String username, final String role) {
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

package com.akbo.auth.api.oauth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import com.akbo.auth.api.config.AuthClientsProperties;
import com.akbo.auth.api.config.ConfiguredClientProvisioner;
import com.akbo.auth.api.service.UserService;
import com.akbo.auth.dao.repository.UserRepository;
import com.akbo.auth.dto.Role;
import com.akbo.auth.dto.UserDto;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

import java.time.Duration;
import java.util.Map;
import java.util.Set;

/**
 * Clients configured without the {@code albedo} profile: only they are registered, and their access
 * tokens carry their configured audiences.
 */
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.MOCK,
        classes = com.akbo.auth.api.AuthApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(
        locations = "classpath:application-test.properties",
        properties = {
            // No albedo profile, and a database of its own so no other test's clients are there
            "spring.profiles.active=default",
            "spring.datasource.url=jdbc:h2:mem:configured-clients-db;DB_CLOSE_DELAY=-1;MODE=MYSQL",
            "app.auth.clients[0].client-id=service-a",
            "app.auth.clients[0].type=confidential",
            "app.auth.clients[0].secret=service-a-secret",
            "app.auth.clients[0].grant-types=client_credentials,password",
            "app.auth.clients[0].scopes=read,write",
            "app.auth.clients[0].audiences=novels-api,reports-api",
            "app.auth.clients[0].access-token-ttl=PT5M",
            "app.auth.clients[1].client-id=service-b",
            "app.auth.clients[1].type=confidential",
            "app.auth.clients[1].secret=service-b-secret",
            "app.auth.clients[1].grant-types=client_credentials",
            "app.auth.clients[1].scopes=read"
        })
@DirtiesContext
class ConfiguredClientsIntegrationTest {

    private static final String USERNAME = "configured-client-user";
    private static final String PASSWORD = "AdminPassword1!";

    @Autowired MockMvc mockMvc;
    @Autowired ObjectMapper objectMapper;
    @Autowired JwtDecoder jwtDecoder;
    @Autowired RegisteredClientRepository registeredClientRepository;
    @Autowired AuthClientsProperties authClientsProperties;
    @Autowired PasswordEncoder passwordEncoder;
    @Autowired UserService userService;
    @Autowired UserRepository userRepository;

    @Test
    void onlyTheConfiguredClientsAreRegistered() {
        assertThat(registeredClientRepository.findByClientId("service-a")).isNotNull();
        assertThat(registeredClientRepository.findByClientId("service-b")).isNotNull();
        for (String albedoClient : new String[] {"albedo-client", "test-client", "albedo-mobile"}) {
            assertThat(registeredClientRepository.findByClientId(albedoClient)).isNull();
        }
        assertThat(registeredClientRepository.findByClientId("albedo-cli")).isNull();
    }

    @Test
    void clientCredentialsToken_carriesTheConfiguredAudiencesAndLifetime() throws Exception {
        Jwt jwt = token(clientCredentials("service-a", "service-a-secret"));

        assertThat(jwt.getAudience()).containsExactly("novels-api", "reports-api");
        assertThat(Duration.between(jwt.getIssuedAt(), jwt.getExpiresAt()))
                .isEqualTo(Duration.ofMinutes(5));
    }

    @Test
    void passwordGrantToken_carriesTheConfiguredAudiences() throws Exception {
        createUser();

        Jwt jwt =
                token(
                        post("/oauth2/token")
                                .with(httpBasic("service-a", "service-a-secret"))
                                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                .param("grant_type", "password")
                                .param("username", USERNAME)
                                .param("password", PASSWORD)
                                .param("scope", "read"));

        assertThat(jwt.getAudience()).containsExactly("novels-api", "reports-api");
        // A configured client without a subject type gets the opaque subject
        assertThat(jwt.getSubject())
                .isEqualTo(userRepository.findByUsername(USERNAME).orElseThrow().getSubject());
        assertThat(jwt.getClaimAsString("preferred_username")).isEqualTo(USERNAME);
    }

    @Test
    void passwordGrant_isRefusedForAClientWithoutThePasswordGrantType() throws Exception {
        createUser();

        mockMvc.perform(
                        post("/oauth2/token")
                                .with(httpBasic("service-b", "service-b-secret"))
                                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                .param("grant_type", "password")
                                .param("username", USERNAME)
                                .param("password", PASSWORD)
                                .param("scope", "read"))
                .andExpect(status().isBadRequest())
                .andExpect(
                        org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath(
                                        "$.error")
                                .value("unauthorized_client"));
    }

    @Test
    void clientWithoutAudiences_getsItsClientIdAsAudience() throws Exception {
        Jwt jwt = token(clientCredentials("service-b", "service-b-secret"));

        assertThat(jwt.getAudience()).containsExactly("service-b");
        assertThat(Duration.between(jwt.getIssuedAt(), jwt.getExpiresAt()))
                .isEqualTo(Duration.ofHours(1));
    }

    @Test
    void provisioningAgain_keepsTheStoredRegistration() {
        RegisteredClient before = registeredClientRepository.findByClientId("service-a");

        new ConfiguredClientProvisioner(authClientsProperties, passwordEncoder)
                .provision(registeredClientRepository);

        RegisteredClient after = registeredClientRepository.findByClientId("service-a");
        assertThat(after).isEqualTo(before);
        assertThat(after.getId()).isEqualTo("service-a");
    }

    private MockHttpServletRequestBuilder clientCredentials(
            final String clientId, final String secret) {
        return post("/oauth2/token")
                .with(httpBasic(clientId, secret))
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .param("grant_type", "client_credentials")
                .param("scope", "read");
    }

    @SuppressWarnings("unchecked")
    private Jwt token(final MockHttpServletRequestBuilder request) throws Exception {
        String body =
                mockMvc.perform(request.accept(MediaType.APPLICATION_JSON))
                        .andExpect(status().isOk())
                        .andReturn()
                        .getResponse()
                        .getContentAsString();
        Map<String, Object> response = objectMapper.readValue(body, Map.class);
        return jwtDecoder.decode((String) response.get("access_token"));
    }

    private void createUser() {
        try {
            userService.loadUserByUsername(USERNAME);
            return;
        } catch (UsernameNotFoundException notYetCreated) {
            // create below
        }
        UserDto user = new UserDto();
        user.setUsername(USERNAME);
        user.setPassword(PASSWORD);
        user.setEmailAddress("configured@example.com");
        user.setRoles(Set.of(Role.ROLE_USER));
        userService.createUser(user);
    }
}

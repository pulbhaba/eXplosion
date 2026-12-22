package com.akbo.auth.api.security;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.emptyOrNullString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.nullValue;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import com.akbo.auth.api.service.UserService;
import com.akbo.auth.dao.entity.User;
import com.akbo.auth.dao.repository.UserRepository;
import com.akbo.auth.dto.Role;
import com.akbo.auth.dto.UserDto;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.util.Map;
import java.util.Set;

/**
 * Exercises account self-service under {@code /user/me} and the {@code name} access-token claim
 * through the real security filter chain.
 */
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.MOCK,
        classes = com.akbo.auth.api.AuthApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(locations = "classpath:application-test.properties")
@DirtiesContext
class AccountSelfServiceIntegrationTest {

    private static final String PASSWORD = "AdminPassword1!";
    private static final String NEW_PASSWORD = "Changed-Password2";
    private static final java.util.concurrent.atomic.AtomicInteger REGISTRATION_ADDRESS =
            new java.util.concurrent.atomic.AtomicInteger();

    @Autowired MockMvc mockMvc;
    @Autowired UserService userService;
    @Autowired UserRepository userRepository;
    @Autowired PasswordEncoder passwordEncoder;
    @Autowired ObjectMapper objectMapper;
    @Autowired JwtDecoder jwtDecoder;

    @Test
    void me_returnsTheSignedInAccount() throws Exception {
        createAccount("self-reader", "Pen Name", Role.ROLE_USER, Role.ROLE_EDITOR);

        mockMvc.perform(get("/user/me").header("Authorization", bearer(accessToken("self-reader"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id", notNullValue()))
                .andExpect(jsonPath("$.username", equalTo("self-reader")))
                .andExpect(jsonPath("$.firstName", equalTo("First")))
                .andExpect(jsonPath("$.lastName", equalTo("Last")))
                .andExpect(jsonPath("$.emailAddress", equalTo("self-reader@example.com")))
                .andExpect(jsonPath("$.displayName", equalTo("Pen Name")))
                .andExpect(jsonPath("$.roles", contains("ROLE_EDITOR", "ROLE_USER")))
                .andExpect(jsonPath("$.createdTime", notNullValue()))
                .andExpect(jsonPath("$.password").doesNotExist());
    }

    @Test
    void me_requiresBearerToken() throws Exception {
        createAccount("self-basic", null, Role.ROLE_USER);

        mockMvc.perform(get("/user/me")).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/user/me").with(httpBasic("self-basic", PASSWORD)))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void me_refusesClientCredentialsToken() throws Exception {
        String clientToken = clientCredentialsToken();

        mockMvc.perform(get("/user/me").header("Authorization", bearer(clientToken)))
                .andExpect(status().isForbidden());
        mockMvc.perform(
                        patch("/user/me")
                                .header("Authorization", bearer(clientToken))
                                .contentType(MediaType.APPLICATION_JSON)
                                .content("{\"displayName\":\"Client\"}"))
                .andExpect(status().isForbidden());
        mockMvc.perform(
                        put("/user/me/password")
                                .header("Authorization", bearer(clientToken))
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(passwordBody(PASSWORD, NEW_PASSWORD)))
                .andExpect(status().isForbidden());
    }

    @Test
    void patch_updatesOnlyTheFieldsSent() throws Exception {
        createAccount("self-editor", null, Role.ROLE_USER);
        String token = accessToken("self-editor");

        mockMvc.perform(
                        patch("/user/me")
                                .header("Authorization", bearer(token))
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(
                                        """
                                        {
                                          "displayName": "  Night Owl  ",
                                          "firstName": "Ada",
                                          "emailAddress": " ada@example.com "
                                        }
                                        """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username", equalTo("self-editor")))
                .andExpect(jsonPath("$.displayName", equalTo("Night Owl")))
                .andExpect(jsonPath("$.firstName", equalTo("Ada")))
                .andExpect(jsonPath("$.lastName", equalTo("Last")))
                .andExpect(jsonPath("$.emailAddress", equalTo("ada@example.com")))
                .andExpect(jsonPath("$.roles", contains("ROLE_USER")));

        // Null or blank clears an optional field
        mockMvc.perform(
                        patch("/user/me")
                                .header("Authorization", bearer(token))
                                .contentType(MediaType.APPLICATION_JSON)
                                .content("{\"displayName\":\"   \",\"lastName\":null}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.displayName", nullValue()))
                .andExpect(jsonPath("$.lastName", nullValue()))
                .andExpect(jsonPath("$.firstName", equalTo("Ada")));

        User stored = userRepository.findByUsername("self-editor").orElseThrow();
        assertThat(stored.getDisplayName(), nullValue());
        assertThat(stored.getEmailAddress(), equalTo("ada@example.com"));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "{\"displayName\":\"123456789012345678901234567890123456789012345678901\"}",
                "{\"displayName\":\"Tab\\tName\"}",
                "{\"displayName\":\"Line\\nBreak\"}",
                "{\"displayName\":\"admin\\u202Egnp.exe\\u200B\"}",
                "{\"firstName\":\"Zero\\u200BWidth\"}",
                "{\"emailAddress\":\"not-an-address\"}",
                "{\"emailAddress\":\"\"}",
                "{\"emailAddress\":null}",
                "{\"username\":\"someone-else\"}",
                "{\"roles\":[\"ROLE_ADMIN\"]}",
                "{\"displayName\":\"Valid\",\"roles\":[\"ROLE_ADMIN\"]}"
            })
    void patch_rejectsInvalidOrNonEditableFields(final String body) throws Exception {
        createAccount("self-invalid", "Original", Role.ROLE_USER);

        mockMvc.perform(
                        patch("/user/me")
                                .header("Authorization", bearer(accessToken("self-invalid")))
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(body))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.statusCode", equalTo(400)));

        User stored = userRepository.findByUsername("self-invalid").orElseThrow();
        assertThat(stored.getDisplayName(), equalTo("Original"));
        assertThat(stored.getUsername(), equalTo("self-invalid"));
        assertThat(stored.getEmailAddress(), equalTo("self-invalid@example.com"));
        assertThat(
                stored.getAuthorities().stream().map(authority -> authority.getRole()).toList(),
                contains(Role.ROLE_USER));
    }

    @Test
    void patch_displayNameOfFiftyCharacters_isAccepted() throws Exception {
        createAccount("self-long", null, Role.ROLE_USER);
        String fifty = "12345678901234567890123456789012345678901234567890";

        mockMvc.perform(
                        patch("/user/me")
                                .header("Authorization", bearer(accessToken("self-long")))
                                .contentType(MediaType.APPLICATION_JSON)
                                .content("{\"displayName\":\"" + fifty + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.displayName", equalTo(fifty)));
    }

    @Test
    void patch_fiftyEmojiAndZwjSequences_areStored() throws Exception {
        createAccount("self-emoji", null, Role.ROLE_USER);
        String token = accessToken("self-emoji");
        // 50 code points, 100 UTF-16 units
        String fiftyEmoji = "\uD83D\uDCDA".repeat(50);
        String technologist = "Ink \uD83D\uDC69\u200D\uD83D\uDCBB";

        for (String displayName : new String[] {fiftyEmoji, technologist}) {
            mockMvc.perform(
                            patch("/user/me")
                                    .header("Authorization", bearer(token))
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content(
                                            objectMapper.writeValueAsString(
                                                    Map.of("displayName", displayName))))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.displayName", equalTo(displayName)));
            assertThat(
                    userRepository.findByUsername("self-emoji").orElseThrow().getDisplayName(),
                    equalTo(displayName));
        }
        assertThat(nameClaim(accessToken("self-emoji")), equalTo(technologist));
    }

    @Test
    void patch_emailUsedByAnotherAccount_isConflict() throws Exception {
        createAccount("self-taken", null, Role.ROLE_USER);
        createAccount("self-wants", null, Role.ROLE_USER);
        String token = accessToken("self-wants");

        mockMvc.perform(
                        patch("/user/me")
                                .header("Authorization", bearer(token))
                                .contentType(MediaType.APPLICATION_JSON)
                                .content("{\"emailAddress\":\"SELF-TAKEN@example.com\"}"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.statusCode", equalTo(409)));

        // Sending the account's own address again is not a conflict
        mockMvc.perform(
                        patch("/user/me")
                                .header("Authorization", bearer(token))
                                .contentType(MediaType.APPLICATION_JSON)
                                .content("{\"emailAddress\":\"self-wants@example.com\"}"))
                .andExpect(status().isOk());

        assertThat(
                userRepository.findByUsername("self-wants").orElseThrow().getEmailAddress(),
                equalTo("self-wants@example.com"));
    }

    @Test
    void passwordChange_replacesPasswordAndRevokesRefreshTokens() throws Exception {
        createAccount("self-password", null, Role.ROLE_USER);
        Map<String, Object> firstSession = tokens("self-password", PASSWORD);
        Map<String, Object> secondSession = tokens("self-password", PASSWORD);
        String accessToken = (String) firstSession.get("access_token");

        mockMvc.perform(
                        put("/user/me/password")
                                .header("Authorization", bearer(accessToken))
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(passwordBody(PASSWORD, NEW_PASSWORD)))
                .andExpect(status().isNoContent());

        User stored = userRepository.findByUsername("self-password").orElseThrow();
        assertThat(passwordEncoder.matches(NEW_PASSWORD, stored.getPassword()), equalTo(true));

        // Every refresh token issued before the change is refused
        expectRefreshRejected((String) firstSession.get("refresh_token"));
        expectRefreshRejected((String) secondSession.get("refresh_token"));

        // The old password no longer signs in; the new one does
        mockMvc.perform(passwordGrant("self-password", PASSWORD))
                .andExpect(status().is4xxClientError());
        Map<String, Object> newSession = tokens("self-password", NEW_PASSWORD);
        refresh((String) newSession.get("refresh_token"));

        // The access token used for the change stays valid until it expires
        mockMvc.perform(get("/user/me").header("Authorization", bearer(accessToken)))
                .andExpect(status().isOk());
    }

    @Test
    void passwordChange_withWrongCurrentPassword_isForbidden() throws Exception {
        createAccount("self-wrong", null, Role.ROLE_USER);
        Map<String, Object> session = tokens("self-wrong", PASSWORD);

        mockMvc.perform(
                        put("/user/me/password")
                                .header(
                                        "Authorization",
                                        bearer((String) session.get("access_token")))
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(passwordBody("Wrong-Password3", NEW_PASSWORD)))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.statusCode", equalTo(403)));

        User stored = userRepository.findByUsername("self-wrong").orElseThrow();
        assertThat(passwordEncoder.matches(PASSWORD, stored.getPassword()), equalTo(true));
        // The failed check counts toward the sign-in lockout like any failed sign-in
        assertThat(stored.getFailedLoginAttempts(), equalTo(1));
        // Nothing was revoked
        refresh((String) session.get("refresh_token"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"short1!A", "alllowercase-password1", "NoDigitsHere!!", ""})
    void passwordChange_enforcesPasswordPolicy(final String newPassword) throws Exception {
        createAccount("self-policy", null, Role.ROLE_USER);

        mockMvc.perform(
                        put("/user/me/password")
                                .header("Authorization", bearer(accessToken("self-policy")))
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(passwordBody(PASSWORD, newPassword)))
                .andExpect(status().isBadRequest());

        User stored = userRepository.findByUsername("self-policy").orElseThrow();
        assertThat(passwordEncoder.matches(PASSWORD, stored.getPassword()), equalTo(true));
    }

    @Test
    void passwordChange_withoutCurrentPassword_isBadRequest() throws Exception {
        createAccount("self-missing", null, Role.ROLE_USER);

        mockMvc.perform(
                        put("/user/me/password")
                                .header("Authorization", bearer(accessToken("self-missing")))
                                .contentType(MediaType.APPLICATION_JSON)
                                .content("{\"newPassword\":\"" + NEW_PASSWORD + "\"}"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void nameClaim_isUsernameWithoutDisplayName() throws Exception {
        createAccount("self-plain", null, Role.ROLE_USER);
        Map<String, Object> session = tokens("self-plain", PASSWORD);

        assertThat(nameClaim((String) session.get("access_token")), equalTo("self-plain"));
        assertThat(
                nameClaim(
                        (String)
                                refresh((String) session.get("refresh_token")).get("access_token")),
                equalTo("self-plain"));
    }

    @Test
    void nameClaim_followsDisplayNameOnPasswordAndRefreshGrants() throws Exception {
        createAccount("self-named", "Quill", Role.ROLE_USER);
        Map<String, Object> session = tokens("self-named", PASSWORD);
        String refreshToken = (String) session.get("refresh_token");

        assertThat(nameClaim((String) session.get("access_token")), equalTo("Quill"));
        assertThat(nameClaim((String) refresh(refreshToken).get("access_token")), equalTo("Quill"));

        mockMvc.perform(
                        patch("/user/me")
                                .header(
                                        "Authorization",
                                        bearer((String) session.get("access_token")))
                                .contentType(MediaType.APPLICATION_JSON)
                                .content("{\"displayName\":\"Ink Well\"}"))
                .andExpect(status().isOk());

        // The next refresh reads the display name from the database
        assertThat(
                nameClaim((String) refresh(refreshToken).get("access_token")), equalTo("Ink Well"));
        assertThat(nameClaim(accessToken("self-named")), equalTo("Ink Well"));

        // Clearing it falls back to the username
        mockMvc.perform(
                        patch("/user/me")
                                .header(
                                        "Authorization",
                                        bearer((String) session.get("access_token")))
                                .contentType(MediaType.APPLICATION_JSON)
                                .content("{\"displayName\":null}"))
                .andExpect(status().isOk());
        assertThat(
                nameClaim((String) refresh(refreshToken).get("access_token")),
                equalTo("self-named"));
    }

    @Test
    void clientCredentialsToken_hasNoNameClaim() throws Exception {
        assertThat(jwtDecoder.decode(clientCredentialsToken()).hasClaim("name"), equalTo(false));
    }

    @Test
    void registration_acceptsOptionalDisplayName() throws Exception {
        mockMvc.perform(
                        register()
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(
                                        """
                                        {
                                          "username": "self-registered",
                                          "password": "AdminPassword1!",
                                          "emailAddress": "self-registered@example.com",
                                          "displayName": " Registered Author "
                                        }
                                        """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.displayName", equalTo("Registered Author")));

        assertThat(nameClaim(accessToken("self-registered")), equalTo("Registered Author"));
    }

    @Test
    void registration_rejectsInvalidDisplayName() throws Exception {
        mockMvc.perform(
                        register()
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(
                                        """
                                        {
                                          "username": "self-bad-name",
                                          "password": "AdminPassword1!",
                                          "emailAddress": "self-bad-name@example.com",
                                          "displayName": "Bad\\u0007Name"
                                        }
                                        """))
                .andExpect(status().isBadRequest());

        assertThat(userService.userExists("self-bad-name"), equalTo(false));
    }

    @Test
    void registration_ofTakenUsername_isConflictWithoutAccountData() throws Exception {
        createAccount("self-existing", "Existing Author", Role.ROLE_USER);

        mockMvc.perform(
                        register()
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(
                                        """
                                        {
                                          "username": "self-existing",
                                          "password": "AnotherPassword1!",
                                          "emailAddress": "someone-new@example.com"
                                        }
                                        """))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.statusCode", equalTo(409)))
                .andExpect(jsonPath("$.message", equalTo("This username is not available.")))
                .andExpect(jsonPath("$.username").doesNotExist())
                .andExpect(jsonPath("$.emailAddress").doesNotExist())
                .andExpect(jsonPath("$.displayName").doesNotExist())
                .andExpect(jsonPath("$.roles").doesNotExist());
    }

    @Test
    void registration_ofUsernameDifferingOnlyInCase_isConflict() throws Exception {
        createAccount("self-cased", null, Role.ROLE_USER);

        mockMvc.perform(
                        register()
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(
                                        """
                                        {
                                          "username": "Self-Cased",
                                          "password": "AnotherPassword1!",
                                          "emailAddress": "cased@example.com"
                                        }
                                        """))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.message", equalTo("This username is not available.")));

        assertThat(userService.userExists("Self-Cased"), equalTo(false));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "ab",
                "self name",
                "self/name",
                "self%2Fname",
                "self;name",
                "self\\name",
                "self..name",
                "self.",
                ".self",
                "_self",
                "sélf",
                "self@example.com"
            })
    void registration_ofUsernameOutsidePolicy_isBadRequest(final String username) throws Exception {
        mockMvc.perform(
                        register()
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(
                                        objectMapper.writeValueAsString(
                                                Map.of(
                                                        "username",
                                                        username,
                                                        "password",
                                                        "AdminPassword1!",
                                                        "emailAddress",
                                                        "policy@example.com"))))
                .andExpect(status().isBadRequest())
                .andExpect(
                        jsonPath(
                                "$.message",
                                equalTo(com.akbo.auth.util.UsernamePolicy.INVALID_MESSAGE)));

        assertThat(userService.userExists(username), equalTo(false));
    }

    @Test
    void registration_acceptsUsernameAtPolicyLimits() throws Exception {
        String username = "a1." + "b".repeat(26) + "_-9";
        mockMvc.perform(
                        register()
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(
                                        objectMapper.writeValueAsString(
                                                Map.of(
                                                        "username",
                                                        username,
                                                        "password",
                                                        "AdminPassword1!",
                                                        "emailAddress",
                                                        "limits@example.com"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username", equalTo(username)));
    }

    @Test
    void registration_ofEmailUsedByAnotherAccount_isConflict() throws Exception {
        createAccount("self-email-owner", null, Role.ROLE_USER);

        mockMvc.perform(
                        register()
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(
                                        """
                                        {
                                          "username": "self-email-copier",
                                          "password": "AdminPassword1!",
                                          "emailAddress": "SELF-EMAIL-OWNER@example.com"
                                        }
                                        """))
                .andExpect(status().isConflict());

        assertThat(userService.userExists("self-email-copier"), equalTo(false));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "\"emailAddress\": \"not-an-address\"",
                "\"emailAddress\": \" \"",
                "\"emailAddress\": \"ok@example.com\", \"firstName\": \"Bad\\u202EName\"",
                "\"emailAddress\": \"ok@example.com\", \"lastName\": \"%s\""
            })
    void registration_appliesTheProfileRules(final String fields) throws Exception {
        String body =
                "{\"username\": \"self-rules\", \"password\": \"AdminPassword1!\", "
                        + fields.replace("%s", "x".repeat(101))
                        + "}";

        mockMvc.perform(register().contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isBadRequest());

        assertThat(userService.userExists("self-rules"), equalTo(false));
    }

    @Test
    void registration_withoutEmailAddress_isBadRequest() throws Exception {
        mockMvc.perform(
                        register()
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(
                                        """
                                        {"username": "self-no-email", "password": "AdminPassword1!"}
                                        """))
                .andExpect(status().isBadRequest());

        assertThat(userService.userExists("self-no-email"), equalTo(false));
    }

    @ParameterizedTest
    @ValueSource(strings = {"me", "ME", "api", "Users", "oauth2", "null"})
    void registration_refusesReservedUsername(final String username) throws Exception {
        mockMvc.perform(
                        register()
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(
                                        objectMapper.writeValueAsString(
                                                Map.of(
                                                        "username",
                                                        username,
                                                        "password",
                                                        "AdminPassword1!",
                                                        "emailAddress",
                                                        "me@example.com"))))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message", equalTo("This username is not available.")));

        assertThat(userService.userExists(username), equalTo(false));
    }

    /** Each registration from its own address, so the per-address rate limit never applies. */
    private org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder register() {
        String address = "10.9.0." + REGISTRATION_ADDRESS.incrementAndGet();
        return post("/public/user/register")
                .with(
                        request -> {
                            request.setRemoteAddr(address);
                            return request;
                        });
    }

    private void createAccount(
            final String username, final String displayName, final String... roles) {
        UserDto account = new UserDto();
        account.setUsername(username);
        account.setPassword(PASSWORD);
        account.setFirstName("First");
        account.setLastName("Last");
        account.setEmailAddress(username + "@example.com");
        account.setDisplayName(displayName);
        account.setRoles(Set.of(roles));
        userService.createUser(account);
    }

    private String nameClaim(final String accessToken) {
        return jwtDecoder.decode(accessToken).getClaimAsString("name");
    }

    private String accessToken(final String username) throws Exception {
        return (String) tokens(username, PASSWORD).get("access_token");
    }

    private org.springframework.test.web.servlet.RequestBuilder passwordGrant(
            final String username, final String password) {
        return post("/oauth2/token")
                .with(httpBasic("test-client", "test-secret"))
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .accept(MediaType.APPLICATION_JSON)
                .param("grant_type", "password")
                .param("username", username)
                .param("password", password)
                .param("scope", "read");
    }

    private Map<String, Object> tokens(final String username, final String password)
            throws Exception {
        MvcResult result =
                mockMvc.perform(passwordGrant(username, password))
                        .andExpect(status().isOk())
                        .andExpect(jsonPath("$.access_token", not(emptyOrNullString())))
                        .andExpect(jsonPath("$.refresh_token", not(emptyOrNullString())))
                        .andReturn();
        return readMap(result);
    }

    private Map<String, Object> refresh(final String refreshToken) throws Exception {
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
        return readMap(result);
    }

    private void expectRefreshRejected(final String refreshToken) throws Exception {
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

    private String clientCredentialsToken() throws Exception {
        MvcResult result =
                mockMvc.perform(
                                post("/oauth2/token")
                                        .with(httpBasic("test-client", "test-secret"))
                                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                        .param("grant_type", "client_credentials")
                                        .param("scope", "read"))
                        .andExpect(status().isOk())
                        .andReturn();
        return (String) readMap(result).get("access_token");
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> readMap(final MvcResult result) throws Exception {
        return objectMapper.readValue(result.getResponse().getContentAsString(), Map.class);
    }

    private static String passwordBody(final String currentPassword, final String newPassword) {
        return "{\"currentPassword\":\""
                + currentPassword
                + "\",\"newPassword\":\""
                + newPassword
                + "\"}";
    }

    private static String bearer(final String accessToken) {
        return "Bearer " + accessToken;
    }
}

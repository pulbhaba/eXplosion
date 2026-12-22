package com.akbo.auth.api.security;

import static com.akbo.auth.api.support.MockMvcSessionSupport.isLoginSessionOf;
import static com.akbo.auth.api.support.MockMvcSessionSupport.storedAttribute;
import static com.akbo.auth.api.support.MockMvcSessionSupport.storedId;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.emptyOrNullString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.notNullValue;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import com.akbo.auth.api.mfa.MfaService;
import com.akbo.auth.api.mfa.MfaTestCodes;
import com.akbo.auth.api.security.mfa.PendingMfaLogin;
import com.akbo.auth.api.service.UserService;
import com.akbo.auth.dao.repository.UserMfaRecoveryCodeRepository;
import com.akbo.auth.dao.repository.UserMfaRepository;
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
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.core.session.SessionRegistry;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.session.jdbc.JdbcIndexedSessionRepository;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.convention.TestBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

/** {@code DELETE /admin/users/{username}/mfa} and the {@code mfaEnabled} field. */
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.MOCK,
        classes = com.akbo.auth.api.AuthApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(locations = "classpath:application-test.properties")
@DirtiesContext
class AdminMfaResetIntegrationTest {

    private static final String PASSWORD = "AdminPassword1!";
    private static final Clock CLOCK = Clock.fixed(Instant.now(), ZoneOffset.UTC);
    private static final AtomicInteger ADDRESSES = new AtomicInteger();

    @Autowired MockMvc mockMvc;
    @Autowired UserService userService;
    @Autowired UserRepository userRepository;
    @Autowired UserMfaRepository userMfaRepository;
    @Autowired UserMfaRecoveryCodeRepository recoveryCodeRepository;
    @Autowired MfaService mfaService;
    @Autowired SessionRegistry sessionRegistry;
    @Autowired JdbcIndexedSessionRepository sessionRepository;
    @Autowired ObjectMapper objectMapper;

    @TestBean Clock clock;

    static Clock clock() {
        return CLOCK;
    }

    private String admin;
    private String adminToken;

    @BeforeEach
    void setUp() throws Exception {
        admin = newUser(Role.ROLE_ADMIN);
        adminToken = (String) passwordGrant(admin, null).get("access_token");
    }

    @Test
    void reset_removesMfaRevokesTokensAndEndsSessions() throws Exception {
        String username = newUser(Role.ROLE_USER);
        Mfa mfa = enableMfa(username);
        Long userId = userRepository.findByUsername(username).orElseThrow().getId();
        String refreshToken = (String) passwordGrant(username, mfa.code(1)).get("refresh_token");
        // A completed hosted login, and another one waiting for its code
        MockHttpSession signedIn = new MockHttpSession();
        formLogin(signedIn, username);
        submitCode(signedIn, mfa.recoveryCodes().get(1)).andExpect(redirectedUrl("/"));
        assertThat(isLoginSessionOf(sessionRegistry, signedIn, username), is(true));
        MockHttpSession waiting = new MockHttpSession();
        formLogin(waiting, username);
        assertThat(
                storedAttribute(sessionRepository, waiting, PendingMfaLogin.SESSION_ATTRIBUTE),
                notNullValue());

        resetMfa(username)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username", equalTo(username)))
                .andExpect(jsonPath("$.mfaEnabled", equalTo(false)));

        assertThat(mfaService.isEnabled(username), is(false));
        assertThat(userMfaRepository.findById(userId).isPresent(), is(false));
        assertThat(recoveryCodeRepository.countByUserIdAndUsedAtIsNull(userId), is(0L));
        // Refresh tokens and login sessions are gone
        refresh(refreshToken)
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error", equalTo("invalid_grant")));
        assertThat(sessionRegistry.getSessionInformation(storedId(signedIn)).isExpired(), is(true));
        // The waiting second step cannot complete, not even with a recovery code
        submitCode(waiting, mfa.recoveryCodes().get(0)).andExpect(redirectedUrl("/login"));
        assertThat(authenticated(waiting), is(false));
        // The password alone signs in now, and the user can set MFA up again
        assertThat(passwordGrant(username, null).get("access_token"), notNullValue());
        assertThat(mfaService.startSetup(username).secret(), not(emptyOrNullString()));
    }

    @Test
    void reset_ofAPendingSetupOnly_clearsItAndSucceeds() throws Exception {
        String username = newUser(Role.ROLE_USER);
        mfaService.startSetup(username);
        Long userId = userRepository.findByUsername(username).orElseThrow().getId();

        resetMfa(username)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.mfaEnabled", is(false)));

        assertThat(userMfaRepository.findById(userId).isPresent(), is(false));
    }

    @Test
    void reset_withoutMfa_isAConflict() throws Exception {
        String username = newUser(Role.ROLE_USER);

        resetMfa(username)
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.statusCode", equalTo(409)))
                .andExpect(jsonPath("$.data.error", containsString("not enabled")));
    }

    @Test
    void reset_ofTheAdministratorsOwnAccount_isAConflictAndKeepsMfa() throws Exception {
        mfaService.startSetup(admin);

        resetMfa(admin)
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.data.error", containsString("own")));

        Long adminId = userRepository.findByUsername(admin).orElseThrow().getId();
        assertThat(userMfaRepository.findById(adminId).isPresent(), is(true));
    }

    @Test
    void reset_ofAnUnknownAccount_isNotFound() throws Exception {
        resetMfa("no-such-account-" + UUID.randomUUID())
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.data.error", containsString("Account was not found.")));
    }

    @Test
    void reset_isRefusedWithoutAdminRole() throws Exception {
        String username = newUser(Role.ROLE_USER);
        enableMfa(username);
        String reader = newUser(Role.ROLE_USER, Role.ROLE_EDITOR);
        String readerToken = (String) passwordGrant(reader, null).get("access_token");

        mockMvc.perform(
                        delete("/admin/users/{username}/mfa", username)
                                .header("Authorization", "Bearer " + readerToken))
                .andExpect(status().isForbidden());
        mockMvc.perform(delete("/admin/users/{username}/mfa", username))
                .andExpect(status().isUnauthorized());

        assertThat(mfaService.isEnabled(username), is(true));
    }

    @Test
    void mfaEnabled_isShownInTheListAndTheDetail() throws Exception {
        String withMfa = newUser(Role.ROLE_USER);
        enableMfa(withMfa);
        String pendingOnly = newUser(Role.ROLE_USER);
        mfaService.startSetup(pendingOnly);

        mockMvc.perform(
                        get("/admin/users/{username}", withMfa)
                                .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.mfaEnabled", equalTo(true)));
        mockMvc.perform(
                        get("/admin/users/{username}", pendingOnly)
                                .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.mfaEnabled", equalTo(false)));
        mockMvc.perform(
                        get("/admin/users")
                                .param("query", withMfa)
                                .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.items[0].username", equalTo(withMfa)))
                .andExpect(jsonPath("$.items[0].mfaEnabled", equalTo(true)));
        mockMvc.perform(
                        get("/admin/users")
                                .param("query", pendingOnly)
                                .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.items[0].mfaEnabled", equalTo(false)));
    }

    // --- Helpers ---

    private record Mfa(String secret, List<String> recoveryCodes, long step) {

        /** A code for {@code offset} steps after the one the enable request used. */
        String code(final int offset) {
            return MfaTestCodes.code(secret, step + offset);
        }
    }

    private ResultActions resetMfa(final String username) throws Exception {
        return mockMvc.perform(
                delete("/admin/users/{username}/mfa", username)
                        .header("Authorization", "Bearer " + adminToken));
    }

    private String newUser(final String... roles) {
        String username = "mfareset-" + UUID.randomUUID().toString().substring(0, 8);
        UserDto user = new UserDto();
        user.setUsername(username);
        user.setPassword(PASSWORD);
        user.setEmailAddress(username + "@example.com");
        user.setRoles(Set.of(roles));
        userService.createUser(user);
        return username;
    }

    private Mfa enableMfa(final String username) {
        String secret = mfaService.startSetup(username).secret();
        long step = MfaTestCodes.step(CLOCK.instant());
        List<String> recoveryCodes = mfaService.enable(username, MfaTestCodes.code(secret, step));
        return new Mfa(secret, recoveryCodes, step);
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> passwordGrant(final String username, final String mfaCode)
            throws Exception {
        MockHttpServletRequestBuilder request =
                post("/oauth2/token")
                        .with(httpBasic("test-client", "test-secret"))
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .accept(MediaType.APPLICATION_JSON)
                        .param("grant_type", "password")
                        .param("username", username)
                        .param("password", PASSWORD)
                        .param("scope", "read");
        if (mfaCode != null) {
            request.param("mfa_code", mfaCode);
        }
        String body =
                mockMvc.perform(request)
                        .andExpect(status().isOk())
                        .andReturn()
                        .getResponse()
                        .getContentAsString();
        return objectMapper.readValue(body, Map.class);
    }

    private ResultActions refresh(final String refreshToken) throws Exception {
        return mockMvc.perform(
                post("/oauth2/token")
                        .with(httpBasic("test-client", "test-secret"))
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .accept(MediaType.APPLICATION_JSON)
                        .param("grant_type", "refresh_token")
                        .param("refresh_token", refreshToken));
    }

    private void formLogin(final MockHttpSession session, final String username) throws Exception {
        mockMvc.perform(
                        post("/login")
                                .session(session)
                                .with(csrf())
                                .with(address())
                                .param("username", username)
                                .param("password", PASSWORD))
                .andExpect(redirectedUrl("/login/mfa"));
    }

    private ResultActions submitCode(final MockHttpSession session, final String code)
            throws Exception {
        return mockMvc.perform(
                post("/login/mfa")
                        .session(session)
                        .with(csrf())
                        .with(address())
                        .param("code", code));
    }

    private boolean authenticated(final MockHttpSession session) {
        return storedAttribute(
                        sessionRepository,
                        session,
                        HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY)
                != null;
    }

    private static RequestPostProcessor address() {
        int n = ADDRESSES.incrementAndGet();
        String address = "10.13." + (n / 250) + "." + (n % 250 + 1);
        return request -> {
            request.setRemoteAddr(address);
            return request;
        };
    }
}

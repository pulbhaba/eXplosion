package com.akbo.auth.api.controller;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.emptyOrNullString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.matchesPattern;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.doThrow;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import com.akbo.auth.api.service.UserService;
import com.akbo.auth.dao.repository.UserRepository;
import com.akbo.auth.dto.Role;
import com.akbo.auth.dto.UserDto;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.convention.TestBean;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.web.util.UriComponents;
import org.springframework.web.util.UriComponentsBuilder;

import java.io.ByteArrayOutputStream;
import java.net.URLDecoder;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TimeZone;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** Self-service MFA endpoints under {@code /user/me/mfa} through the real security chain. */
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.MOCK,
        classes = com.akbo.auth.api.AuthApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(locations = "classpath:application-test.properties")
@DirtiesContext
class MfaControllerIntegrationTest {

    private static final String PASSWORD = "AdminPassword1!";
    private static final String WRONG_PASSWORD = "Wrong-Password3";
    private static final MutableClock CLOCK =
            // Real time at the start: the account lock check compares with the system time
            new MutableClock(Instant.now().truncatedTo(ChronoUnit.SECONDS));

    @Autowired MockMvc mockMvc;
    @Autowired UserService userService;
    @Autowired UserRepository userRepository;
    @Autowired ObjectMapper objectMapper;

    /** Real JdbcTemplate; one test makes the token revocation fail. */
    @MockitoSpyBean JdbcTemplate jdbcTemplate;

    private static TimeZone originalTimeZone;

    // Lockout stores times from the UTC application clock and checks them in the system zone
    @BeforeAll
    static void useUtc() {
        originalTimeZone = TimeZone.getDefault();
        TimeZone.setDefault(TimeZone.getTimeZone("UTC"));
    }

    @AfterAll
    static void restoreTimeZone() {
        TimeZone.setDefault(originalTimeZone);
    }

    /** Replaces the application clock so TOTP steps are under the test's control. */
    @TestBean Clock clock;

    static Clock clock() {
        return CLOCK;
    }

    @BeforeEach
    void nextStep() {
        // Every test starts well past the steps earlier tests used
        CLOCK.advance(Duration.ofMinutes(5));
    }

    @Test
    void status_isOffForNewAccount() throws Exception {
        createAccount("mfa-off");

        mockMvc.perform(get("/user/me/mfa").header("Authorization", bearer(accessToken("mfa-off"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enabled", equalTo(false)))
                .andExpect(jsonPath("$.enabledAt", nullValue()))
                .andExpect(jsonPath("$.recoveryCodesRemaining", equalTo(0)));
    }

    @Test
    void unauthenticated_isUnauthorized() throws Exception {
        mockMvc.perform(get("/user/me/mfa")).andExpect(status().isUnauthorized());
        mockMvc.perform(json(post("/user/me/mfa/setup"), null, "{\"currentPassword\":\"x\"}"))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(json(post("/user/me/mfa/enable"), null, "{\"code\":\"123456\"}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void setup_returnsSecretAndOtpauthUri() throws Exception {
        createAccount("mfa-setup");
        String token = accessToken("mfa-setup");

        MvcResult result =
                mockMvc.perform(setupRequest(token, PASSWORD))
                        .andExpect(status().isOk())
                        .andExpect(
                                header().string(
                                                HttpHeaders.CACHE_CONTROL,
                                                containsString("no-store")))
                        .andExpect(jsonPath("$.secret", matchesPattern("[A-Z2-7]{32}")))
                        .andExpect(jsonPath("$.otpauthUri", not(emptyOrNullString())))
                        .andReturn();
        Map<String, Object> body = readMap(result);
        String secret = (String) body.get("secret");
        UriComponents uri =
                UriComponentsBuilder.fromUriString((String) body.get("otpauthUri")).build();

        assertThat(uri.getScheme(), equalTo("otpauth"));
        assertThat(uri.getHost(), equalTo("totp"));
        assertThat(
                URLDecoder.decode(uri.getPath(), StandardCharsets.UTF_8),
                containsString("mfa-setup"));
        assertThat(uri.getQueryParams().getFirst("secret"), equalTo(secret));
        assertThat(uri.getQueryParams().getFirst("issuer"), not(emptyOrNullString()));
        assertThat(uri.getQueryParams().getFirst("algorithm"), equalTo("SHA1"));
        assertThat(uri.getQueryParams().getFirst("digits"), equalTo("6"));
        assertThat(uri.getQueryParams().getFirst("period"), equalTo("30"));

        // A second setup replaces the pending secret; the old one no longer enables
        String newer = setup(token);
        assertThat(newer, not(equalTo(secret)));
        mockMvc.perform(enableRequest(token, totp(secret, 0))).andExpect(status().isBadRequest());
        mockMvc.perform(enableRequest(token, totp(newer, 0))).andExpect(status().isOk());
    }

    @Test
    void wrongPassword_isForbiddenLikePasswordChange() throws Exception {
        createAccount("mfa-wrong");
        String token = accessToken("mfa-wrong");

        expectWrongPassword(mockMvc.perform(setupRequest(token, WRONG_PASSWORD)));
        assertThat(
                userRepository.findByUsername("mfa-wrong").orElseThrow().getFailedLoginAttempts(),
                equalTo(1));

        String secret = setup(token);
        enable(token, secret, 0);
        expectWrongPassword(
                mockMvc.perform(disableRequest(token, WRONG_PASSWORD, totp(secret, 1))));
        expectWrongPassword(
                mockMvc.perform(regenerateRequest(token, WRONG_PASSWORD, totp(secret, 1))));

        // The wrong password was refused before the code was used, so the code still works
        mockMvc.perform(regenerateRequest(token, PASSWORD, totp(secret, 1)))
                .andExpect(status().isOk());
    }

    @Test
    void setup_whenEnabled_isConflict() throws Exception {
        createAccount("mfa-twice");
        String token = accessToken("mfa-twice");
        enable(token, setup(token), 0);

        mockMvc.perform(setupRequest(token, PASSWORD))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.statusCode", equalTo(409)));
    }

    @Test
    void enable_returnsRecoveryCodesAndRevokesRefreshTokens() throws Exception {
        createAccount("mfa-enable");
        Map<String, Object> session = tokens("mfa-enable");
        String token = (String) session.get("access_token");
        String secret = setup(token);

        MvcResult result =
                mockMvc.perform(enableRequest(token, totp(secret, 0)))
                        .andExpect(status().isOk())
                        .andExpect(
                                header().string(
                                                HttpHeaders.CACHE_CONTROL,
                                                containsString("no-store")))
                        .andExpect(jsonPath("$.recoveryCodes", hasSize(10)))
                        .andReturn();
        assertThat(readMap(result).get("recoveryCodes"), notNullValue());

        expectRefreshRejected((String) session.get("refresh_token"));

        mockMvc.perform(get("/user/me/mfa").header("Authorization", bearer(token)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enabled", equalTo(true)))
                .andExpect(jsonPath("$.enabledAt", equalTo(CLOCK.instant().toString())))
                .andExpect(jsonPath("$.recoveryCodesRemaining", equalTo(10)));

        // The code used to enable cannot be replayed; already enabled is a conflict
        mockMvc.perform(enableRequest(token, totp(secret, 0))).andExpect(status().isConflict());
    }

    @Test
    void enable_withWrongCode_isBadRequestAndRevokesNothing() throws Exception {
        createAccount("mfa-badcode");
        Map<String, Object> session = tokens("mfa-badcode");
        String token = (String) session.get("access_token");
        String secret = setup(token);

        mockMvc.perform(enableRequest(token, wrongCode(secret)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.statusCode", equalTo(400)));

        refresh((String) session.get("refresh_token"));
        mockMvc.perform(get("/user/me/mfa").header("Authorization", bearer(token)))
                .andExpect(jsonPath("$.enabled", equalTo(false)));
    }

    @Test
    void enable_withoutSetup_isConflict() throws Exception {
        createAccount("mfa-nosetup");

        mockMvc.perform(enableRequest(accessToken("mfa-nosetup"), "123456"))
                .andExpect(status().isConflict());
    }

    @Test
    void missingFields_areBadRequest() throws Exception {
        createAccount("mfa-missing");
        String token = accessToken("mfa-missing");

        mockMvc.perform(json(post("/user/me/mfa/setup"), token, "{}"))
                .andExpect(status().isBadRequest());
        mockMvc.perform(json(post("/user/me/mfa/enable"), token, "{}"))
                .andExpect(status().isBadRequest());
        mockMvc.perform(
                        json(
                                post("/user/me/mfa/disable"),
                                token,
                                "{\"currentPassword\":\"" + PASSWORD + "\"}"))
                .andExpect(status().isBadRequest());
        mockMvc.perform(json(post("/user/me/mfa/recovery-codes"), token, "{\"code\":\"123456\"}"))
                .andExpect(status().isBadRequest());
        mockMvc.perform(
                        post("/user/me/mfa/setup")
                                .header("Authorization", bearer(token))
                                .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isBadRequest());
    }

    @Test
    void disable_withTotp_turnsMfaOff() throws Exception {
        createAccount("mfa-disable");
        String token = accessToken("mfa-disable");
        String secret = setup(token);
        enable(token, secret, 0);

        mockMvc.perform(disableRequest(token, PASSWORD, wrongCode(secret)))
                .andExpect(status().isBadRequest());
        mockMvc.perform(disableRequest(token, PASSWORD, totp(secret, 1)))
                .andExpect(status().isNoContent());

        mockMvc.perform(get("/user/me/mfa").header("Authorization", bearer(token)))
                .andExpect(jsonPath("$.enabled", equalTo(false)))
                .andExpect(jsonPath("$.recoveryCodesRemaining", equalTo(0)));
    }

    @Test
    void disable_withRecoveryCode_turnsMfaOff() throws Exception {
        createAccount("mfa-recover");
        String token = accessToken("mfa-recover");
        List<String> codes = enable(token, setup(token), 0);

        mockMvc.perform(disableRequest(token, PASSWORD, codes.get(3)))
                .andExpect(status().isNoContent());

        mockMvc.perform(get("/user/me/mfa").header("Authorization", bearer(token)))
                .andExpect(jsonPath("$.enabled", equalTo(false)));
    }

    @Test
    void disableAndRegenerate_whenOff_areConflict() throws Exception {
        createAccount("mfa-notenabled");
        String token = accessToken("mfa-notenabled");

        mockMvc.perform(disableRequest(token, PASSWORD, "123456")).andExpect(status().isConflict());
        mockMvc.perform(regenerateRequest(token, PASSWORD, "123456"))
                .andExpect(status().isConflict());
    }

    @Test
    void regenerate_replacesRecoveryCodes() throws Exception {
        createAccount("mfa-regen");
        String token = accessToken("mfa-regen");
        String secret = setup(token);
        List<String> oldCodes = enable(token, secret, 0);

        // Recovery codes are not accepted for regeneration
        mockMvc.perform(regenerateRequest(token, PASSWORD, oldCodes.get(0)))
                .andExpect(status().isBadRequest());

        MvcResult result =
                mockMvc.perform(regenerateRequest(token, PASSWORD, totp(secret, 1)))
                        .andExpect(status().isOk())
                        .andExpect(
                                header().string(
                                                HttpHeaders.CACHE_CONTROL,
                                                containsString("no-store")))
                        .andExpect(jsonPath("$.recoveryCodes", hasSize(10)))
                        .andReturn();
        @SuppressWarnings("unchecked")
        List<String> newCodes = (List<String>) readMap(result).get("recoveryCodes");
        assertThat(newCodes.stream().anyMatch(oldCodes::contains), equalTo(false));

        // Old codes stop working, new ones work
        mockMvc.perform(disableRequest(token, PASSWORD, oldCodes.get(1)))
                .andExpect(status().isBadRequest());
        mockMvc.perform(disableRequest(token, PASSWORD, newCodes.get(1)))
                .andExpect(status().isNoContent());
    }

    @Test
    void enable_whenRevocationFails_leavesMfaOffAndTokensValid() throws Exception {
        createAccount("mfa-rollback");
        Map<String, Object> session = tokens("mfa-rollback");
        String token = (String) session.get("access_token");
        String secret = setup(token);
        doThrow(new DataAccessResourceFailureException("database unavailable"))
                .when(jdbcTemplate)
                .update(
                        "DELETE FROM oauth2_authorization WHERE principal_name = ?",
                        "mfa-rollback");

        // No handler maps it, so the server answers 500
        assertThrows(Exception.class, () -> mockMvc.perform(enableRequest(token, totp(secret, 0))));

        mockMvc.perform(get("/user/me/mfa").header("Authorization", bearer(token)))
                .andExpect(jsonPath("$.enabled", equalTo(false)));
        refresh((String) session.get("refresh_token"));
    }

    @Test
    void wrongCodesInDisableAndRegenerate_countTowardLockout() throws Exception {
        createAccount("mfa-guess");
        String token = accessToken("mfa-guess");
        String secret = setup(token);
        enable(token, secret, 0);

        mockMvc.perform(disableRequest(token, PASSWORD, wrongCode(secret)))
                .andExpect(status().isBadRequest());
        mockMvc.perform(regenerateRequest(token, PASSWORD, wrongCode(secret)))
                .andExpect(status().isBadRequest());
        assertThat(failedAttempts("mfa-guess"), equalTo(2));

        // Default limit: 5 failures lock the account
        for (int i = 0; i < 3; i++) {
            mockMvc.perform(disableRequest(token, PASSWORD, wrongCode(secret)))
                    .andExpect(status().isBadRequest());
        }
        assertThat(
                userRepository.findByUsername("mfa-guess").orElseThrow().isAccountNonLocked(),
                equalTo(false));

        // Locked: refused even with the right password and code
        mockMvc.perform(disableRequest(token, PASSWORD, totp(secret, 1)))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/user/me/mfa").header("Authorization", bearer(token)))
                .andExpect(jsonPath("$.enabled", equalTo(true)));
    }

    // --- helpers ---

    private int failedAttempts(final String username) {
        return userRepository.findByUsername(username).orElseThrow().getFailedLoginAttempts();
    }

    private void expectWrongPassword(final ResultActions actions) throws Exception {
        actions.andExpect(status().isForbidden())
                .andExpect(jsonPath("$.statusCode", equalTo(403)))
                .andExpect(jsonPath("$.message", equalTo("Current password is incorrect.")));
    }

    private String setup(final String token) throws Exception {
        MvcResult result =
                mockMvc.perform(setupRequest(token, PASSWORD))
                        .andExpect(status().isOk())
                        .andReturn();
        return (String) readMap(result).get("secret");
    }

    @SuppressWarnings("unchecked")
    private List<String> enable(final String token, final String secret, final int stepOffset)
            throws Exception {
        MvcResult result =
                mockMvc.perform(enableRequest(token, totp(secret, stepOffset)))
                        .andExpect(status().isOk())
                        .andReturn();
        return (List<String>) readMap(result).get("recoveryCodes");
    }

    private org.springframework.test.web.servlet.RequestBuilder setupRequest(
            final String token, final String password) throws Exception {
        return json(
                post("/user/me/mfa/setup"),
                token,
                objectMapper.writeValueAsString(Map.of("currentPassword", password)));
    }

    private org.springframework.test.web.servlet.RequestBuilder enableRequest(
            final String token, final String code) throws Exception {
        return json(
                post("/user/me/mfa/enable"),
                token,
                objectMapper.writeValueAsString(Map.of("code", code)));
    }

    private org.springframework.test.web.servlet.RequestBuilder disableRequest(
            final String token, final String password, final String code) throws Exception {
        return json(
                post("/user/me/mfa/disable"),
                token,
                objectMapper.writeValueAsString(Map.of("currentPassword", password, "code", code)));
    }

    private org.springframework.test.web.servlet.RequestBuilder regenerateRequest(
            final String token, final String password, final String code) throws Exception {
        return json(
                post("/user/me/mfa/recovery-codes"),
                token,
                objectMapper.writeValueAsString(Map.of("currentPassword", password, "code", code)));
    }

    private static org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder json(
            final org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder
                    builder,
            final String token,
            final String body) {
        if (token != null) {
            builder.header("Authorization", bearer(token));
        }
        return builder.contentType(MediaType.APPLICATION_JSON).content(body);
    }

    /** RFC 6238 code of {@code secret} at the current step plus {@code stepOffset}. */
    private static String totp(final String secret, final int stepOffset) throws Exception {
        long step = CLOCK.instant().getEpochSecond() / 30 + stepOffset;
        Mac mac = Mac.getInstance("HmacSHA1");
        mac.init(new SecretKeySpec(base32Decode(secret), "HmacSHA1"));
        byte[] hash = mac.doFinal(ByteBuffer.allocate(Long.BYTES).putLong(step).array());
        int offset = hash[hash.length - 1] & 0x0f;
        int binary =
                ((hash[offset] & 0x7f) << 24)
                        | ((hash[offset + 1] & 0xff) << 16)
                        | ((hash[offset + 2] & 0xff) << 8)
                        | (hash[offset + 3] & 0xff);
        return String.format(Locale.ROOT, "%06d", binary % 1_000_000);
    }

    /** A 6-digit code valid at none of the accepted steps. */
    private static String wrongCode(final String secret) throws Exception {
        Set<String> valid = Set.of(totp(secret, -1), totp(secret, 0), totp(secret, 1));
        for (int candidate = 0; ; candidate++) {
            String code = String.format(Locale.ROOT, "%06d", candidate);
            if (!valid.contains(code)) {
                return code;
            }
        }
    }

    private static byte[] base32Decode(final String text) {
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int buffer = 0;
        int bits = 0;
        for (char c : text.toCharArray()) {
            buffer = (buffer << 5) | alphabet.indexOf(c);
            bits += 5;
            if (bits >= 8) {
                out.write((buffer >> (bits - 8)) & 0xff);
                bits -= 8;
            }
        }
        return out.toByteArray();
    }

    private void createAccount(final String username) {
        UserDto account = new UserDto();
        account.setUsername(username);
        account.setPassword(PASSWORD);
        account.setFirstName("First");
        account.setLastName("Last");
        account.setEmailAddress(username + "@example.com");
        account.setRoles(Set.of(Role.ROLE_USER));
        userService.createUser(account);
    }

    private String accessToken(final String username) throws Exception {
        return (String) tokens(username).get("access_token");
    }

    private Map<String, Object> tokens(final String username) throws Exception {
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
        return readMap(result);
    }

    private void refresh(final String refreshToken) throws Exception {
        mockMvc.perform(refreshRequest(refreshToken)).andExpect(status().isOk());
    }

    private void expectRefreshRejected(final String refreshToken) throws Exception {
        mockMvc.perform(refreshRequest(refreshToken))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error", equalTo("invalid_grant")));
    }

    private static org.springframework.test.web.servlet.RequestBuilder refreshRequest(
            final String refreshToken) {
        return post("/oauth2/token")
                .with(httpBasic("test-client", "test-secret"))
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .accept(MediaType.APPLICATION_JSON)
                .param("grant_type", "refresh_token")
                .param("refresh_token", refreshToken);
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> readMap(final MvcResult result) throws Exception {
        return objectMapper.readValue(result.getResponse().getContentAsString(), Map.class);
    }

    private static String bearer(final String token) {
        return "Bearer " + token;
    }

    /** Clock whose time the tests move. */
    static final class MutableClock extends Clock {
        private volatile Instant now;

        MutableClock(final Instant now) {
            this.now = now;
        }

        void advance(final Duration duration) {
            now = now.plus(duration);
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(final ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }
}

package com.akbo.auth.api.metrics;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import com.akbo.auth.api.mfa.MfaService;
import com.akbo.auth.api.mfa.MfaTestCodes;
import com.akbo.auth.api.service.UserService;
import com.akbo.auth.dto.Role;
import com.akbo.auth.dto.UserDto;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.Meter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

/** The authentication counters, driven through the real filter chains. */
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.MOCK,
        classes = com.akbo.auth.api.AuthApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(locations = "classpath:application-test.properties")
@DirtiesContext
class AuthenticationMetricsIntegrationTest {

    private static final String PASSWORD = "MetricsPassword1!";
    private static final String CLIENT = "test-client";
    private static final AtomicInteger ADDRESSES = new AtomicInteger();

    @Autowired MockMvc mockMvc;
    @Autowired MeterRegistry registry;
    @Autowired UserService userService;
    @Autowired MfaService mfaService;
    @Autowired ObjectMapper objectMapper;

    @Test
    void passwordGrant_countsTheSignInAndTheIssuedToken() throws Exception {
        String username = newUser();
        double successes = logins("success");
        double issued = issued("password", CLIENT);

        assertThat(passwordGrant(username, PASSWORD, null).getResponse().getStatus(), is(200));

        assertThat(logins("success") - successes, is(1.0));
        assertThat(issued("password", CLIENT) - issued, is(1.0));
    }

    @Test
    void wrongPasswordAndLockedAccount_countAsFailureAndLocked() throws Exception {
        String username = newUser();
        double failures = logins("failure");
        double locked = logins("locked");

        for (int attempt = 0; attempt < 5; attempt++) {
            passwordGrant(username, "wrong-password", null);
        }
        assertThat(logins("failure") - failures, is(5.0));

        passwordGrant(username, PASSWORD, null);
        assertThat(logins("locked") - locked, is(1.0));
        assertThat(logins("failure") - failures, is(5.0));
    }

    @Test
    void hostedLogin_countsOneSignIn() throws Exception {
        String username = newUser();
        double successes = logins("success");

        mockMvc.perform(
                        post("/login")
                                .session(new MockHttpSession())
                                .with(csrf())
                                .with(address())
                                .param("username", username)
                                .param("password", PASSWORD))
                .andExpect(status().is3xxRedirection());

        assertThat(logins("success") - successes, is(1.0));
    }

    @Test
    void clientCredentialsAndBearerCalls_areNotSignIns() throws Exception {
        String username = newUser();
        String accessToken = accessToken(passwordGrant(username, PASSWORD, null));
        double successes = logins("success");
        double issued = issued("client_credentials", CLIENT);

        mockMvc.perform(
                        tokenRequest()
                                .param("grant_type", "client_credentials")
                                .param("scope", "read"))
                .andExpect(status().isOk());
        mockMvc.perform(
                        get("/user/" + username)
                                .header("Authorization", "Bearer " + accessToken)
                                .accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk());

        assertThat(issued("client_credentials", CLIENT) - issued, is(1.0));
        assertThat(logins("success") - successes, is(0.0));
    }

    @Test
    void secondStep_countsCodeChecks_andTheSignInOnlyOnceTheCodeIsRight() throws Exception {
        String username = newUser();
        String secret = mfaService.startSetup(username).secret();
        List<String> recoveryCodes =
                mfaService.enable(
                        username, MfaTestCodes.code(secret, MfaTestCodes.step(Instant.now())));
        double successes = logins("success");
        double failures = logins("failure");
        double codeFailures = mfa("failure");
        double codeSuccesses = mfa("success");

        String wrongCode = MfaTestCodes.wrongCode(secret, Instant.now());
        assertThat(passwordGrant(username, PASSWORD, wrongCode).getResponse().getStatus(), is(400));
        assertThat(mfa("failure") - codeFailures, is(1.0));
        assertThat(logins("failure") - failures, is(0.0));
        assertThat(logins("success") - successes, is(0.0));

        assertThat(
                passwordGrant(username, PASSWORD, recoveryCodes.get(0)).getResponse().getStatus(),
                is(200));
        assertThat(mfa("success") - codeSuccesses, is(1.0));
        assertThat(logins("success") - successes, is(1.0));
    }

    @Test
    void revocationEndpointAndLogout_countRevocations() throws Exception {
        String username = newUser();
        double endpoint = revoked("revocation_endpoint");
        double logout = revoked("logout");

        Map<String, Object> first = tokens(passwordGrant(username, PASSWORD, null));
        mockMvc.perform(
                        post("/oauth2/revoke")
                                .with(httpBasic(CLIENT, "test-secret"))
                                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                .param("token", (String) first.get("refresh_token")))
                .andExpect(status().isOk());
        assertThat(revoked("revocation_endpoint") - endpoint, is(1.0));

        Map<String, Object> second = tokens(passwordGrant(username, PASSWORD, null));
        mockMvc.perform(
                        post("/user/logout")
                                .header("Authorization", "Bearer " + second.get("access_token"))
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(
                                        "{\"refreshToken\":\""
                                                + second.get("refresh_token")
                                                + "\"}"))
                .andExpect(status().isNoContent());
        assertThat(revoked("logout") - logout, is(2.0));
    }

    @Test
    void tags_neverCarryUsernamesOrTokens() throws Exception {
        String username = newUser();
        String accessToken = accessToken(passwordGrant(username, PASSWORD, null));
        passwordGrant(username, "wrong-password", null);

        Set<String> allowedKeys =
                Set.of(
                        AuthenticationMetrics.RESULT,
                        AuthenticationMetrics.GRANT_TYPE,
                        AuthenticationMetrics.CLIENT_ID,
                        AuthenticationMetrics.SOURCE);
        for (Meter meter : registry.getMeters()) {
            if (!meter.getId().getName().startsWith("auth.")) {
                continue;
            }
            for (Tag tag : meter.getId().getTags()) {
                assertThat(allowedKeys, hasItem(tag.getKey()));
                assertThat(tag.getValue(), not(is(username)));
                assertThat(tag.getValue(), not(is(accessToken)));
            }
        }
    }

    // --- Helpers ---

    private double logins(final String result) {
        return count(AuthenticationMetrics.LOGINS, AuthenticationMetrics.RESULT, result);
    }

    private double mfa(final String result) {
        return count(AuthenticationMetrics.MFA_VERIFICATIONS, AuthenticationMetrics.RESULT, result);
    }

    private double revoked(final String source) {
        return count(AuthenticationMetrics.TOKENS_REVOKED, AuthenticationMetrics.SOURCE, source);
    }

    private double issued(final String grantType, final String clientId) {
        Counter counter =
                registry.find(AuthenticationMetrics.TOKENS_ISSUED)
                        .tag(AuthenticationMetrics.GRANT_TYPE, grantType)
                        .tag(AuthenticationMetrics.CLIENT_ID, clientId)
                        .counter();
        return counter == null ? 0 : counter.count();
    }

    private double count(final String name, final String key, final String value) {
        Counter counter = registry.find(name).tag(key, value).counter();
        return counter == null ? 0 : counter.count();
    }

    private String newUser() {
        String username = "metrics-" + UUID.randomUUID().toString().substring(0, 8);
        UserDto user = new UserDto();
        user.setUsername(username);
        user.setPassword(PASSWORD);
        user.setEmailAddress(username + "@example.com");
        user.setRoles(Set.of(Role.ROLE_USER));
        userService.createUser(user);
        return username;
    }

    private MockHttpServletRequestBuilder tokenRequest() {
        return post("/oauth2/token")
                .with(httpBasic(CLIENT, "test-secret"))
                .with(address())
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .accept(MediaType.APPLICATION_JSON);
    }

    private MvcResult passwordGrant(final String username, final String password, final String code)
            throws Exception {
        MockHttpServletRequestBuilder request =
                tokenRequest()
                        .param("grant_type", "password")
                        .param("username", username)
                        .param("password", password)
                        .param("scope", "read");
        if (code != null) {
            request.param("mfa_code", code);
        }
        return mockMvc.perform(request).andReturn();
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> tokens(final MvcResult result) throws Exception {
        assertThat(result.getResponse().getStatus(), is(200));
        return objectMapper.readValue(result.getResponse().getContentAsString(), Map.class);
    }

    private String accessToken(final MvcResult result) throws Exception {
        return (String) tokens(result).get("access_token");
    }

    /** A new client address per request, so the per-address rate limit stays out of the way. */
    private static RequestPostProcessor address() {
        int n = ADDRESSES.incrementAndGet();
        String address = "10.92." + (n / 250) + "." + (n % 250 + 1);
        return request -> {
            request.setRemoteAddr(address);
            return request;
        };
    }
}

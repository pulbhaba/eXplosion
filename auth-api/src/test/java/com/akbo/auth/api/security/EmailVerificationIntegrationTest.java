package com.akbo.auth.api.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import com.akbo.auth.api.service.UserService;
import com.akbo.auth.api.service.notification.EmailVerificationNotificationService;
import com.akbo.auth.dao.entity.EmailVerificationToken;
import com.akbo.auth.dao.entity.User;
import com.akbo.auth.dao.repository.EmailVerificationTokenRepository;
import com.akbo.auth.dao.repository.UserRepository;
import com.akbo.auth.dto.Role;
import com.akbo.auth.dto.UserDto;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * The email verification flow through the real filter chain: a signed-in account asks for a link
 * ({@code POST /user/me/email-verification}), the notification provider receives it, and the public
 * endpoint uses it ({@code POST /public/email-verification}). Also covers the reset of the
 * verification when the address changes.
 */
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.MOCK,
        classes = com.akbo.auth.api.AuthApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(
        locations = "classpath:application-test.properties",
        properties = {
            "app.auth.email-verification.link-base-url=https://app.example/verify-email/",
            "app.auth.email-verification.token-ttl=PT2H",
            "app.auth.email-verification.resend-interval=PT1M"
        })
@DirtiesContext
class EmailVerificationIntegrationTest {

    private static final String PASSWORD = "AdminPassword1!";
    private static final String LINK_PREFIX = "https://app.example/verify-email/";
    private static final AtomicInteger ADDRESSES = new AtomicInteger();

    @Autowired MockMvc mockMvc;
    @Autowired UserService userService;
    @Autowired UserRepository userRepository;
    @Autowired EmailVerificationTokenRepository tokenRepository;
    @Autowired ObjectMapper objectMapper;

    @MockitoBean EmailVerificationNotificationService notificationService;

    @BeforeEach
    void resetNotifications() {
        clearInvocations(notificationService);
    }

    @Test
    void link_verifiesTheAddressOnce() throws Exception {
        String username = newAccount();
        String accessToken = accessToken(username);
        assertThat(user(username).isEmailVerified()).isFalse();

        String token = requestLink(accessToken);

        // Only a hash of the token is stored, bound to the address the link was sent to
        EmailVerificationToken stored =
                tokenRepository.findByTokenHash(sha256(token)).orElseThrow();
        assertThat(stored.getUserId()).isEqualTo(user(username).getId());
        assertThat(stored.getEmailAddress()).isEqualTo(username + "@example.com");
        assertThat(Duration.between(stored.getCreatedAt(), stored.getExpiresAt()))
                .isEqualTo(Duration.ofHours(2));
        assertThat(tokenRepository.findAll())
                .extracting(EmailVerificationToken::getTokenHash)
                .doesNotContain(token);

        consume(token)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value("Email address verified."));
        assertThat(user(username).isEmailVerified()).isTrue();
        mockMvc.perform(get("/user/me").header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.emailVerified").value(true));

        // Single use
        consume(token)
                .andExpect(status().isBadRequest())
                .andExpect(
                        jsonPath("$.message")
                                .value("This email verification link has already been used."));

        // A verified address needs no new link
        mockMvc.perform(
                        post("/user/me/email-verification")
                                .header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isConflict());
    }

    @Test
    void expiredLink_isRefused() throws Exception {
        String username = newAccount();
        String token = requestLink(accessToken(username));
        EmailVerificationToken stored =
                tokenRepository.findByTokenHash(sha256(token)).orElseThrow();
        stored.setExpiresAt(Instant.now().minusSeconds(1));
        tokenRepository.save(stored);

        consume(token)
                .andExpect(status().isBadRequest())
                .andExpect(
                        jsonPath("$.message")
                                .value(
                                        "This email verification link has expired. Ask for a new"
                                                + " one."));
        assertThat(user(username).isEmailVerified()).isFalse();
    }

    @Test
    void linkForAnEarlierAddress_isRefusedAfterTheAddressChanges() throws Exception {
        String username = newAccount();
        String accessToken = accessToken(username);
        String token = requestLink(accessToken);

        changeEmail(accessToken, username + "-new@example.com").andExpect(status().isOk());

        consume(token)
                .andExpect(status().isBadRequest())
                .andExpect(
                        jsonPath("$.message")
                                .value(
                                        "This email verification link was sent to an address the"
                                                + " account no longer uses."));
        assertThat(user(username).isEmailVerified()).isFalse();
    }

    @Test
    void addressChange_clearsTheVerification() throws Exception {
        String username = newAccount();
        String accessToken = accessToken(username);
        consume(requestLink(accessToken)).andExpect(status().isOk());
        assertThat(user(username).isEmailVerified()).isTrue();

        // Sending the same address again keeps it verified
        changeEmail(accessToken, username + "@example.com")
                .andExpect(jsonPath("$.emailVerified").value(true));
        assertThat(user(username).isEmailVerified()).isTrue();

        changeEmail(accessToken, username + "-other@example.com")
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.emailVerified").value(false));
        assertThat(user(username).isEmailVerified()).isFalse();

        // The new address can be verified with a new link once the resend interval has passed
        backdateLinks(username);
        String token = requestLink(accessToken);
        assertThat(tokenRepository.findByTokenHash(sha256(token)).orElseThrow().getEmailAddress())
                .isEqualTo(username + "-other@example.com");
        consume(token).andExpect(status().isOk());
        assertThat(user(username).isEmailVerified()).isTrue();
    }

    @Test
    void newLink_replacesTheUnusedOne_andIsRateLimitedPerAccount() throws Exception {
        String username = newAccount();
        String accessToken = accessToken(username);
        String first = requestLink(accessToken);

        // Within the resend interval
        mockMvc.perform(
                        post("/user/me/email-verification")
                                .header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isTooManyRequests());

        // Once the interval has passed, a new link replaces the first one
        backdateLinks(username);
        String second = requestLink(accessToken);

        consume(first)
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("This email verification link is invalid."));
        consume(second).andExpect(status().isOk());
    }

    @Test
    void unknownOrMissingToken_isInvalid() throws Exception {
        consume("not-a-real-token")
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("This email verification link is invalid."));
        mockMvc.perform(
                        post("/public/email-verification")
                                .with(address())
                                .contentType(MediaType.APPLICATION_JSON)
                                .content("{}"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void accountWithoutAddress_getsNoLink() throws Exception {
        String username = "no-mail-" + UUID.randomUUID().toString().substring(0, 8);
        UserDto account = new UserDto();
        account.setUsername(username);
        account.setPassword(PASSWORD);
        account.setRoles(Set.of(Role.ROLE_USER));
        userService.createUser(account);

        mockMvc.perform(
                        post("/user/me/email-verification")
                                .header("Authorization", "Bearer " + accessToken(username)))
                .andExpect(status().isConflict())
                .andExpect(
                        jsonPath("$.message").value("The account has no email address to verify."));
        verify(notificationService, never()).notify(any(), anyString(), anyString());
    }

    @Test
    void requestingALink_needsASignedInAccount() throws Exception {
        mockMvc.perform(post("/user/me/email-verification")).andExpect(status().isUnauthorized());
    }

    // --- Helpers ---

    /** Asks for a link and returns the token the notification provider was given. */
    private String requestLink(final String accessToken) throws Exception {
        clearInvocations(notificationService);
        mockMvc.perform(
                        post("/user/me/email-verification")
                                .header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isAccepted());
        ArgumentCaptor<User> user = ArgumentCaptor.forClass(User.class);
        ArgumentCaptor<String> address = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<String> link = ArgumentCaptor.forClass(String.class);
        verify(notificationService).notify(user.capture(), address.capture(), link.capture());
        assertThat(address.getValue()).isEqualTo(user.getValue().getEmailAddress());
        assertThat(link.getValue()).startsWith(LINK_PREFIX);
        String token = link.getValue().substring(LINK_PREFIX.length());
        assertThat(token).matches("[A-Za-z0-9_-]{43}");
        return token;
    }

    /** Moves the account's links two minutes into the past, beyond the resend interval. */
    private void backdateLinks(final String username) {
        Long userId = user(username).getId();
        tokenRepository.findAll().stream()
                .filter(link -> link.getUserId().equals(userId))
                .forEach(
                        link -> {
                            link.setCreatedAt(link.getCreatedAt().minus(Duration.ofMinutes(2)));
                            tokenRepository.save(link);
                        });
    }

    private ResultActions consume(final String token) throws Exception {
        return mockMvc.perform(
                post("/public/email-verification")
                        .with(address())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("token", token))));
    }

    private ResultActions changeEmail(final String accessToken, final String emailAddress)
            throws Exception {
        return mockMvc.perform(
                patch("/user/me")
                        .header("Authorization", "Bearer " + accessToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(
                                objectMapper.writeValueAsString(
                                        Map.of("emailAddress", emailAddress))));
    }

    private String newAccount() {
        String username = "verify-" + UUID.randomUUID().toString().substring(0, 8);
        UserDto account = new UserDto();
        account.setUsername(username);
        account.setPassword(PASSWORD);
        account.setEmailAddress(username + "@example.com");
        account.setRoles(Set.of(Role.ROLE_USER));
        userService.createUser(account);
        return username;
    }

    private User user(final String username) {
        return userRepository.findByUsername(username).orElseThrow();
    }

    private String accessToken(final String username) throws Exception {
        MvcResult result =
                mockMvc.perform(
                                post("/oauth2/token")
                                        .with(httpBasic("test-client", "test-secret"))
                                        .with(address())
                                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                        .param("grant_type", "password")
                                        .param("username", username)
                                        .param("password", PASSWORD)
                                        .param("scope", "read"))
                        .andExpect(status().isOk())
                        .andReturn();
        @SuppressWarnings("unchecked")
        Map<String, Object> tokens =
                objectMapper.readValue(result.getResponse().getContentAsString(), Map.class);
        return (String) tokens.get("access_token");
    }

    private static String sha256(final String token) throws Exception {
        return HexFormat.of()
                .formatHex(
                        MessageDigest.getInstance("SHA-256")
                                .digest(token.getBytes(StandardCharsets.UTF_8)));
    }

    /** A distinct client address per request, so the per-address rate limit never interferes. */
    private static RequestPostProcessor address() {
        int n = ADDRESSES.incrementAndGet();
        String address = "10.93." + (n / 250) + "." + (n % 250 + 1);
        return request -> {
            request.setRemoteAddr(address);
            return request;
        };
    }
}

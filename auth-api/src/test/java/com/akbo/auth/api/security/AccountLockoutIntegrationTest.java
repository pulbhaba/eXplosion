package com.akbo.auth.api.security;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import com.akbo.auth.api.service.AdminUserService;
import com.akbo.auth.api.service.UserService;
import com.akbo.auth.dao.entity.User;
import com.akbo.auth.dao.repository.UserRepository;
import com.akbo.auth.dto.Role;
import com.akbo.auth.dto.UserDto;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.convention.TestBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Failed sign-in counting and the account lockout, through the real filter chains. The application
 * clock runs a day behind the system clock, so a lock check that read the system clock instead of
 * the application clock would see every lock as already expired.
 */
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.MOCK,
        classes = com.akbo.auth.api.AuthApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(locations = "classpath:application-test.properties")
@DirtiesContext
class AccountLockoutIntegrationTest {

    private static final String PASSWORD = "AdminPassword1!";
    private static final int MAX_FAILED_ATTEMPTS = 5;
    private static final String INVALID_GRANT = "{\"error\":\"invalid_grant\"}";
    private static final AtomicInteger ADDRESSES = new AtomicInteger();
    private static final MutableClock CLOCK =
            new MutableClock(
                    // Whole seconds, so lockedUntil survives the database's time precision exactly
                    Instant.now().minus(Duration.ofDays(1)).truncatedTo(ChronoUnit.SECONDS));

    @Autowired MockMvc mockMvc;
    @Autowired UserService userService;
    @Autowired UserRepository userRepository;
    @Autowired AdminUserService adminUserService;

    @TestBean Clock clock;

    static Clock clock() {
        return CLOCK;
    }

    @Test
    void passwordGrant_wrongPassword_answersInvalidGrantAndCountsOneAttempt() throws Exception {
        String username = newUser();

        MvcResult result = passwordGrant(username, "wrong-password");

        assertThat(result.getResponse().getStatus(), is(400));
        assertThat(result.getResponse().getContentAsString(), is(INVALID_GRANT));
        assertThat(stored(username).getFailedLoginAttempts(), is(1));
    }

    @Test
    void passwordGrant_unknownAccount_answersInvalidGrant() throws Exception {
        MvcResult result = passwordGrant("no-such-account-" + UUID.randomUUID(), PASSWORD);

        assertThat(result.getResponse().getStatus(), is(400));
        assertThat(result.getResponse().getContentAsString(), is(INVALID_GRANT));
    }

    @Test
    void passwordGrant_locksAfterTheConfiguredAttempts_withoutRevealingTheLock() throws Exception {
        String username = newUser();
        for (int attempt = 1; attempt < MAX_FAILED_ATTEMPTS; attempt++) {
            passwordGrant(username, "wrong-password");
            assertThat(stored(username).getFailedLoginAttempts(), is(attempt));
        }
        assertThat(adminUserService.getUser(username).isLocked(), is(false));
        assertThat(passwordGrant(username, PASSWORD).getResponse().getStatus(), is(200));

        // The right password ended the count; five wrong ones in a row lock the account
        for (int attempt = 0; attempt < MAX_FAILED_ATTEMPTS; attempt++) {
            passwordGrant(username, "wrong-password");
        }
        User locked = stored(username);
        assertThat(locked.getFailedLoginAttempts(), is(MAX_FAILED_ATTEMPTS));
        assertThat(
                locked.getLockedUntil().truncatedTo(ChronoUnit.SECONDS),
                is(LocalDateTime.now(CLOCK).plusMinutes(15).truncatedTo(ChronoUnit.SECONDS)));
        assertThat(adminUserService.getUser(username).isLocked(), is(true));

        // A locked account answers exactly like a wrong password, even with the right one
        MvcResult refused = passwordGrant(username, PASSWORD);
        assertThat(refused.getResponse().getStatus(), is(400));
        assertThat(refused.getResponse().getContentAsString(), is(INVALID_GRANT));

        CLOCK.advance(Duration.ofMinutes(15));
        try {
            assertThat(adminUserService.getUser(username).isLocked(), is(false));
            assertThat(passwordGrant(username, PASSWORD).getResponse().getStatus(), is(200));
            assertThat(stored(username).getFailedLoginAttempts(), is(0));
        } finally {
            CLOCK.advance(Duration.ofMinutes(-15));
        }
    }

    @Test
    void hostedLogin_wrongPassword_countsOneAttemptAndLocksAtTheThreshold() throws Exception {
        String username = newUser();

        assertThat(formLogin(username, "wrong-password"), is("/login?error"));
        assertThat(stored(username).getFailedLoginAttempts(), is(1));

        for (int attempt = 2; attempt <= MAX_FAILED_ATTEMPTS; attempt++) {
            formLogin(username, "wrong-password");
        }
        assertThat(stored(username).getFailedLoginAttempts(), is(MAX_FAILED_ATTEMPTS));
        assertThat(adminUserService.getUser(username).isLocked(), is(true));
        assertThat(formLogin(username, PASSWORD), is("/login?error"));
    }

    // --- Helpers ---

    private String newUser() {
        String username = "lockout-" + UUID.randomUUID().toString().substring(0, 8);
        UserDto user = new UserDto();
        user.setUsername(username);
        user.setPassword(PASSWORD);
        user.setEmailAddress(username + "@example.com");
        user.setRoles(Set.of(Role.ROLE_USER));
        userService.createUser(user);
        return username;
    }

    private User stored(final String username) {
        return userRepository.findByUsername(username).orElseThrow();
    }

    private MvcResult passwordGrant(final String username, final String password) throws Exception {
        return mockMvc.perform(
                        post("/oauth2/token")
                                .with(httpBasic("test-client", "test-secret"))
                                .with(address())
                                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                .accept(MediaType.APPLICATION_JSON)
                                .param("grant_type", "password")
                                .param("username", username)
                                .param("password", password)
                                .param("scope", "read"))
                .andReturn();
    }

    /** Signs in through the hosted login form and returns where it redirects. */
    private String formLogin(final String username, final String password) throws Exception {
        return mockMvc.perform(
                        post("/login")
                                .session(new MockHttpSession())
                                .with(csrf())
                                .with(address())
                                .param("username", username)
                                .param("password", password))
                .andExpect(status().is3xxRedirection())
                .andReturn()
                .getResponse()
                .getRedirectedUrl();
    }

    /** A new client address per request, so the per-address rate limit stays out of the way. */
    private static RequestPostProcessor address() {
        int n = ADDRESSES.incrementAndGet();
        String address = "10.12." + (n / 250) + "." + (n % 250 + 1);
        return request -> {
            request.setRemoteAddr(address);
            return request;
        };
    }

    /** UTC clock the tests move. */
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

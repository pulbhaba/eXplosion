package com.akbo.auth.api.security;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.startsWith;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import com.akbo.auth.api.config.AuthClientsProperties;
import com.akbo.auth.api.config.ConfiguredClientProvisioner;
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
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Password hashing through the real filter chains: new hashes use the configured algorithm
 * (Argon2id by default), and a stored hash in the earlier default format ({@code {bcrypt}} cost 10)
 * still signs in and is re-encoded after a successful hosted login or password grant.
 */
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.MOCK,
        classes = com.akbo.auth.api.AuthApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(locations = "classpath:application-test.properties")
@DirtiesContext
class PasswordHashUpgradeIntegrationTest {

    private static final String PASSWORD = "AdminPassword1!";
    private static final String CLIENT_ID = "test-client";
    private static final String CLIENT_SECRET = "test-secret";
    private static final String ARGON2ID_DEFAULT = "{argon2}$argon2id$v=19$m=19456,t=2,p=1$";
    private static final BCryptPasswordEncoder BCRYPT_10 = new BCryptPasswordEncoder(10);
    private static final AtomicInteger ADDRESSES = new AtomicInteger();

    @Autowired MockMvc mockMvc;
    @Autowired UserService userService;
    @Autowired UserRepository userRepository;
    @Autowired PasswordEncoder passwordEncoder;
    @Autowired RegisteredClientRepository registeredClientRepository;
    @Autowired AuthClientsProperties authClientsProperties;

    @Test
    void newAccount_storesAnArgon2idHash() {
        String username = newUser();

        assertThat(stored(username), startsWith(ARGON2ID_DEFAULT));
    }

    @Test
    void hostedLogin_upgradesAnOldBcryptHash_once() throws Exception {
        String username = newUser();
        String legacy = storeLegacyHash(username);

        assertThat(formLogin(username, PASSWORD), is("/"));

        String upgraded = stored(username);
        assertThat(upgraded, startsWith(ARGON2ID_DEFAULT));
        assertThat(passwordEncoder.matches(PASSWORD, upgraded), is(true));
        assertThat(upgraded.equals(legacy), is(false));

        // An up-to-date hash is not re-encoded again
        assertThat(formLogin(username, PASSWORD), is("/"));
        assertThat(stored(username), is(upgraded));
    }

    @Test
    void hostedLogin_wrongPassword_keepsTheOldHash() throws Exception {
        String username = newUser();
        String legacy = storeLegacyHash(username);

        assertThat(formLogin(username, "wrong-password"), is("/login?error"));

        assertThat(stored(username), is(legacy));
    }

    @Test
    void passwordGrant_upgradesAnOldBcryptHash_once() throws Exception {
        String username = newUser();
        storeLegacyHash(username);

        assertThat(passwordGrant(username, PASSWORD), is(200));

        String upgraded = stored(username);
        assertThat(upgraded, startsWith(ARGON2ID_DEFAULT));
        assertThat(passwordEncoder.matches(PASSWORD, upgraded), is(true));

        assertThat(passwordGrant(username, PASSWORD), is(200));
        assertThat(stored(username), is(upgraded));
    }

    @Test
    void passwordGrant_wrongPassword_keepsTheOldHash() throws Exception {
        String username = newUser();
        String legacy = storeLegacyHash(username);

        assertThat(passwordGrant(username, "wrong-password"), is(400));

        assertThat(stored(username), is(legacy));
    }

    @Test
    void oldBcryptClientSecret_authenticates_isUpgraded_andKeptByTheProvisioner() throws Exception {
        RegisteredClient client = registeredClientRepository.findByClientId(CLIENT_ID);
        String legacy = "{bcrypt}" + BCRYPT_10.encode(CLIENT_SECRET);
        registeredClientRepository.save(RegisteredClient.from(client).clientSecret(legacy).build());

        assertThat(passwordGrant(newUser(), PASSWORD), is(200));

        String upgraded = registeredClientRepository.findByClientId(CLIENT_ID).getClientSecret();
        assertThat(upgraded, startsWith(ARGON2ID_DEFAULT));
        assertThat(passwordEncoder.matches(CLIENT_SECRET, upgraded), is(true));

        // A restart provisions the same configuration again: the stored hash still matches the
        // configured secret, so it is kept and not rehashed
        new ConfiguredClientProvisioner(authClientsProperties, passwordEncoder)
                .provision(registeredClientRepository);
        assertThat(
                registeredClientRepository.findByClientId(CLIENT_ID).getClientSecret(),
                is(upgraded));
        assertThat(passwordGrant(newUser(), PASSWORD), is(200));
    }

    // --- Helpers ---

    private String newUser() {
        String username = "hash-" + UUID.randomUUID().toString().substring(0, 8);
        UserDto user = new UserDto();
        user.setUsername(username);
        user.setPassword(PASSWORD);
        user.setEmailAddress(username + "@example.com");
        user.setRoles(Set.of(Role.ROLE_USER));
        userService.createUser(user);
        return username;
    }

    /** Replaces the account's hash with one in the earlier default format, bcrypt cost 10. */
    private String storeLegacyHash(final String username) {
        String legacy = "{bcrypt}" + BCRYPT_10.encode(PASSWORD);
        User account = userRepository.findByUsername(username).orElseThrow();
        account.setPassword(legacy);
        userRepository.save(account);
        return legacy;
    }

    private String stored(final String username) {
        return userRepository.findByUsername(username).orElseThrow().getPassword();
    }

    private int passwordGrant(final String username, final String password) throws Exception {
        return mockMvc.perform(
                        post("/oauth2/token")
                                .with(httpBasic(CLIENT_ID, CLIENT_SECRET))
                                .with(address())
                                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                .accept(MediaType.APPLICATION_JSON)
                                .param("grant_type", "password")
                                .param("username", username)
                                .param("password", password)
                                .param("scope", "read"))
                .andReturn()
                .getResponse()
                .getStatus();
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
        String address = "10.90." + (n / 250) + "." + (n % 250 + 1);
        return request -> {
            request.setRemoteAddr(address);
            return request;
        };
    }
}

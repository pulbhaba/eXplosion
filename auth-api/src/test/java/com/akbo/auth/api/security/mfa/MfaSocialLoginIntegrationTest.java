package com.akbo.auth.api.security.mfa;

import static com.akbo.auth.api.support.MockMvcSessionSupport.isLoginSessionOf;
import static com.akbo.auth.api.support.MockMvcSessionSupport.storedAttribute;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.nullValue;
import static org.hamcrest.Matchers.startsWith;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import com.akbo.auth.api.mfa.MfaService;
import com.akbo.auth.api.mfa.MfaTestCodes;
import com.akbo.auth.api.service.UserService;
import com.akbo.auth.dto.Role;
import com.akbo.auth.dto.UserDto;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.session.SessionRegistry;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.session.jdbc.JdbcIndexedSessionRepository;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.convention.TestBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.springframework.web.util.UriComponentsBuilder;

import java.io.IOException;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Social login of an account with MFA, end to end through the real filter chain: the identity
 * provider's token and user-info endpoints are served by a local HTTP server, so the OAuth2 client
 * login and the federated account lookup run unchanged.
 */
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.MOCK,
        classes = com.akbo.auth.api.AuthApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(
        locations = "classpath:application-test.properties",
        properties = {
            "app.auth.social-login.enabled=true",
            "spring.security.oauth2.client.registration.test-idp.client-id=albedo-test",
            "spring.security.oauth2.client.registration.test-idp.client-secret=idp-secret",
            "spring.security.oauth2.client.registration.test-idp.authorization-grant-type="
                    + "authorization_code",
            "spring.security.oauth2.client.registration.test-idp.redirect-uri="
                    + "{baseUrl}/login/oauth2/code/{registrationId}",
            "spring.security.oauth2.client.registration.test-idp.scope=profile",
            "spring.security.oauth2.client.provider.test-idp.authorization-uri="
                    + "https://idp.example/authorize",
            "spring.security.oauth2.client.provider.test-idp.user-name-attribute=sub",
            // The identity provider asserts verified addresses, and the accounts' addresses are
            // not verified here, so its identities link under verified-provider-email
            "app.auth.social-login.providers.test-idp.trust-email-verified=true",
            "app.auth.social.linking-policy=verified-provider-email"
        })
@DirtiesContext
class MfaSocialLoginIntegrationTest {

    private static final String PASSWORD = "AdminPassword1!";
    private static final Clock CLOCK = Clock.fixed(Instant.now(), ZoneOffset.UTC);
    private static final AtomicInteger ADDRESSES = new AtomicInteger();

    /** The account the identity provider reports for the next sign-in. */
    private static final AtomicReference<String> SIGNED_IN = new AtomicReference<>();

    private static final HttpServer IDENTITY_PROVIDER = startIdentityProvider();

    @Autowired MockMvc mockMvc;
    @Autowired UserService userService;
    @Autowired MfaService mfaService;
    @Autowired SessionRegistry sessionRegistry;
    @Autowired JdbcIndexedSessionRepository sessionRepository;

    @TestBean Clock clock;

    static Clock clock() {
        return CLOCK;
    }

    @DynamicPropertySource
    static void identityProvider(final DynamicPropertyRegistry registry) {
        String base = "http://127.0.0.1:" + IDENTITY_PROVIDER.getAddress().getPort();
        registry.add(
                "spring.security.oauth2.client.provider.test-idp.token-uri", () -> base + "/token");
        registry.add(
                "spring.security.oauth2.client.provider.test-idp.user-info-uri",
                () -> base + "/userinfo");
    }

    @AfterAll
    static void stopIdentityProvider() {
        IDENTITY_PROVIDER.stop(0);
    }

    @Test
    void socialLogin_withoutMfa_signsIn() throws Exception {
        String username = newUser();
        MockHttpSession session = new MockHttpSession();

        MvcResult result = socialLogin(session, username);

        assertThat(result.getResponse().getRedirectedUrl(), is("/"));
        assertThat(authenticated(session), is(true));
        assertThat(pending(session), nullValue());
        // Roles only: the previous release cannot read the framework's FACTOR_ authorities
        SecurityContext context =
                storedAttribute(
                        sessionRepository,
                        session,
                        HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY);
        assertThat(
                context.getAuthentication().getAuthorities().stream()
                        .map(GrantedAuthority::getAuthority)
                        .toList(),
                is(List.of("ROLE_USER")));
    }

    @Test
    void socialLogin_withMfa_staysPendingUntilTheRightCode() throws Exception {
        String username = newUser();
        Mfa mfa = enableMfa(username);
        MockHttpSession session = new MockHttpSession();

        MvcResult result = socialLogin(session, username);

        assertThat(result.getResponse().getRedirectedUrl(), is("/login/mfa"));
        assertThat(authenticated(session), is(false));
        assertThat(pending(session), notNullValue());
        assertThat(pending(session).username(), is(username));
        assertThat(isLoginSessionOf(sessionRegistry, session, username), is(false));
        // The session does not reach a protected page before the second step
        mockMvc.perform(get("/protected-page").session(session).accept(MediaType.TEXT_HTML))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("http://localhost/login"));
        mockMvc.perform(get("/login/mfa").session(session)).andExpect(status().isOk());

        // A wrong code keeps it pending
        submitCode(session, mfa.wrongCode()).andExpect(status().isUnauthorized());
        assertThat(authenticated(session), is(false));
        assertThat(pending(session), notNullValue());

        // The right code signs in and continues to the page asked for meanwhile
        submitCode(session, mfa.nextCode())
                .andExpect(redirectedUrl("http://localhost/protected-page?continue"));

        assertThat(authenticated(session), is(true));
        assertThat(pending(session), nullValue());
        assertThat(isLoginSessionOf(sessionRegistry, session, username), is(true));
        // Signed in, so the unknown page answers 404 rather than a redirect to the login
        mockMvc.perform(get("/protected-page").session(session).accept(MediaType.TEXT_HTML))
                .andExpect(status().isNotFound());
    }

    // --- Helpers ---

    private record Mfa(String secret, List<String> recoveryCodes, long step) {

        String nextCode() {
            return MfaTestCodes.code(secret, step + 1);
        }

        String wrongCode() {
            return MfaTestCodes.wrongCode(secret, CLOCK.instant());
        }
    }

    /** Starts the login at the client and returns from the identity provider with a code. */
    private MvcResult socialLogin(final MockHttpSession session, final String username)
            throws Exception {
        MvcResult authorization =
                mockMvc.perform(get("/oauth2/authorization/test-idp").session(session))
                        .andExpect(status().is3xxRedirection())
                        .andReturn();
        String location = authorization.getResponse().getRedirectedUrl();
        assertThat(location, startsWith("https://idp.example/authorize"));
        String state =
                URLDecoder.decode(
                        UriComponentsBuilder.fromUriString(location)
                                .build()
                                .getQueryParams()
                                .getFirst("state"),
                        StandardCharsets.UTF_8);

        SIGNED_IN.set(username);
        return mockMvc.perform(
                        get("/login/oauth2/code/test-idp")
                                .session(session)
                                .param("code", "idp-code")
                                .param("state", state))
                .andExpect(status().is3xxRedirection())
                .andReturn();
    }

    private org.springframework.test.web.servlet.ResultActions submitCode(
            final MockHttpSession session, final String code) throws Exception {
        return mockMvc.perform(
                post("/login/mfa")
                        .session(session)
                        .with(csrf())
                        .with(address())
                        .param("code", code));
    }

    private String newUser() {
        String username = "social-" + UUID.randomUUID().toString().substring(0, 8);
        UserDto user = new UserDto();
        user.setUsername(username);
        user.setPassword(PASSWORD);
        user.setEmailAddress(username + "@example.com");
        user.setRoles(Set.of(Role.ROLE_USER));
        userService.createUser(user);
        return username;
    }

    private Mfa enableMfa(final String username) {
        String secret = mfaService.startSetup(username).secret();
        long step = MfaTestCodes.step(CLOCK.instant());
        List<String> recoveryCodes = mfaService.enable(username, MfaTestCodes.code(secret, step));
        return new Mfa(secret, recoveryCodes, step);
    }

    private PendingMfaLogin pending(final MockHttpSession session) {
        return storedAttribute(sessionRepository, session, PendingMfaLogin.SESSION_ATTRIBUTE);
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
        String address = "10.11." + (n / 250) + "." + (n % 250 + 1);
        return request -> {
            request.setRemoteAddr(address);
            return request;
        };
    }

    /**
     * The identity provider's token endpoint (any code) and user-info endpoint, which reports the
     * address of the account in {@link #SIGNED_IN} as verified, so the federated lookup links the
     * identity to that account.
     */
    private static HttpServer startIdentityProvider() {
        try {
            HttpServer server =
                    HttpServer.create(
                            new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
            server.createContext(
                    "/token",
                    exchange ->
                            respond(
                                    exchange,
                                    "{\"access_token\":\"idp-access-token\",\"token_type\":"
                                            + "\"Bearer\",\"expires_in\":300,\"scope\":"
                                            + "\"profile\"}"));
            server.createContext(
                    "/userinfo",
                    exchange -> {
                        String username = SIGNED_IN.get();
                        respond(
                                exchange,
                                "{\"sub\":\"idp-"
                                        + username
                                        + "\",\"email\":\""
                                        + username
                                        + "@example.com\",\"email_verified\":true}");
                    });
            server.start();
            return server;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static void respond(final HttpExchange exchange, final String json) throws IOException {
        exchange.getRequestBody().readAllBytes();
        byte[] body = json.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().add("Content-Type", "application/json");
        exchange.sendResponseHeaders(200, body.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(body);
        }
    }
}

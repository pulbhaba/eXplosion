package com.akbo.auth.api.security;

import static org.assertj.core.api.Assertions.assertThat;
import com.akbo.auth.api.service.UserService;
import com.akbo.auth.dto.Role;
import com.akbo.auth.dto.UserDto;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;

import java.io.IOException;
import java.net.CookieManager;
import java.net.CookiePolicy;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Someone opens the service itself instead of the application. Runs over real HTTP, with a stand-in
 * for the application, because an endless redirect only shows between the two.
 */
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        classes = com.akbo.auth.api.AuthApplication.class)
@TestPropertySource(
        locations = "classpath:application-test.properties",
        properties = {
            "spring.datasource.url=jdbc:h2:mem:direct-visit;DB_CLOSE_DELAY=-1;MODE=MYSQL",
            // Every test signs in from the same address
            "app.auth.rate-limit.max-requests=100",
            "app.auth.clients[0].client-id=direct-app",
            "app.auth.clients[0].type=public",
            "app.auth.clients[0].grant-types=authorization_code",
            "app.auth.clients[0].redirect-uris=" + DirectVisitIntegrationTest.CALLBACK,
            "app.auth.clients[0].scopes=openid"
        })
@DirtiesContext
class DirectVisitIntegrationTest {

    private static final String PASSWORD = "AdminPassword1!";
    static final String CALLBACK = "org.example.app:/callback";
    private static final Pattern CSRF_FIELD =
            Pattern.compile("name=\"_csrf\"[^>]*value=\"([^\"]+)\"");

    /** More than any way to the sign-in page needs, fewer than a browser gives up after. */
    private static final int MAX_REDIRECTS = 10;

    private static final AtomicInteger SIGN_INS_STARTED = new AtomicInteger();
    private static volatile int servicePort;
    private static HttpServer application;

    @LocalServerPort int port;
    @Autowired UserService userService;

    /** The application: its sign-in address starts an authorization request, as Megumin's does. */
    @DynamicPropertySource
    static void startApplication(final DynamicPropertyRegistry registry) throws IOException {
        application =
                HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        application.createContext(
                "/auth/login",
                exchange -> {
                    SIGN_INS_STARTED.incrementAndGet();
                    exchange.getResponseHeaders().add("Location", authorize());
                    exchange.sendResponseHeaders(302, -1);
                    exchange.close();
                });
        application.start();
        registry.add(
                "app.auth.application-sign-in-url",
                () -> "http://127.0.0.1:" + application.getAddress().getPort() + "/auth/login");
    }

    @AfterAll
    static void stopApplication() {
        application.stop(0);
    }

    @BeforeEach
    void reset() {
        servicePort = port;
        SIGN_INS_STARTED.set(0);
    }

    @ParameterizedTest
    @ValueSource(strings = {"/", "/login", "/login?from=bookmark", "/login?error", "/no-such-page"})
    void directVisit_endsInTheApplicationAfterOnePassword(final String address) throws Exception {
        Browser browser = new Browser(true);

        HttpResponse<String> page = browser.open(address);
        assertSignInPage(page);
        assertThat(SIGN_INS_STARTED).hasValue(1);

        assertThat(browser.signIn(page, newUser(), PASSWORD)).startsWith(CALLBACK + "?code=");
        assertThat(SIGN_INS_STARTED).hasValue(1);
    }

    @Test
    void wrongPassword_showsTheMessageAndStillEndsInTheApplication() throws Exception {
        Browser browser = new Browser(true);
        String username = newUser();
        HttpResponse<String> page = browser.open("/login");

        HttpResponse<String> refused = browser.submit(page, username, "wrong");
        assertSignInPage(refused);
        assertThat(refused.uri().toString()).endsWith("/login?error");
        assertThat(refused.body()).contains("Invalid credentials");

        assertThat(browser.signIn(refused, username, PASSWORD)).startsWith(CALLBACK + "?code=");
        assertThat(SIGN_INS_STARTED).hasValue(1);
    }

    @ParameterizedTest
    @ValueSource(strings = {"/", "/login"})
    void blockedCookies_areNamedInsteadOfAnEndlessRedirect(final String address) throws Exception {
        HttpResponse<String> page = new Browser(false).open(address);
        assertThat(page.statusCode()).isEqualTo(200);
        assertThat(page.body()).contains("Allow cookies").doesNotContain("<form");
        assertThat(SIGN_INS_STARTED).hasValueLessThanOrEqualTo(1);
    }

    @Test
    void waitingApplication_isNotInterrupted() throws Exception {
        Browser browser = new Browser(true);
        assertSignInPage(browser.open(URI.create(authorize())));
        // Opened again, as with the browser's reload button
        HttpResponse<String> page = browser.open("/login");
        assertSignInPage(page);
        assertThat(SIGN_INS_STARTED).hasValue(0);

        assertThat(browser.signIn(page, newUser(), PASSWORD)).startsWith(CALLBACK + "?code=");
    }

    /** A form that was open for too long is refused, and the application still waits. */
    @Test
    void staleForm_stillReturnsToTheWaitingApplication() throws Exception {
        Browser browser = new Browser(true);
        HttpResponse<String> page = browser.open(URI.create(authorize()));

        HttpResponse<String> again =
                browser.follow(browser.post(page.uri(), "stale", newUser(), PASSWORD));
        assertSignInPage(again);

        assertThat(browser.signIn(again, newUser(), PASSWORD)).startsWith(CALLBACK + "?code=");
        assertThat(SIGN_INS_STARTED).hasValue(0);
    }

    @Test
    void refusedPost_startsNoSession() throws Exception {
        HttpResponse<String> refused =
                new Browser(true)
                        .send(
                                HttpRequest.newBuilder(
                                                URI.create(
                                                        "http://127.0.0.1:"
                                                                + port
                                                                + "/public/no-such-page"))
                                        .POST(HttpRequest.BodyPublishers.noBody()));
        assertThat(refused.headers().allValues("Set-Cookie")).isEmpty();
    }

    /** The session still holds the request of the finished sign-in, which must not be repeated. */
    @Test
    void visitWhenSignedIn_startsANewSignIn() throws Exception {
        Browser browser = new Browser(true);
        HttpResponse<String> page = browser.open(URI.create(authorize()));
        assertThat(browser.signIn(page, newUser(), PASSWORD)).startsWith(CALLBACK + "?code=");

        assertSignInPage(browser.open("/login"));
        assertThat(SIGN_INS_STARTED).hasValue(1);
    }

    @Test
    void adminPage_isStillReturnedTo() throws Exception {
        Browser browser = new Browser(true);
        HttpResponse<String> page = browser.open("/actuator/metrics");
        assertSignInPage(page);
        assertThat(SIGN_INS_STARTED).hasValue(0);
        assertThat(browser.submit(page, newUser(), PASSWORD).uri().getPath())
                .isEqualTo("/actuator/metrics");
    }

    /** Signed out of any application, without an address to return to. */
    @Test
    void endSession_saysSoAndLeadsBackAfterOnePassword() throws Exception {
        Browser browser = new Browser(true);
        String username = newUser();
        String callback = browser.signIn(browser.open(URI.create(authorize())), username, PASSWORD);

        HttpResponse<String> page =
                browser.open("/connect/logout?id_token_hint=" + browser.idToken(callback));
        assertThat(page.statusCode()).isEqualTo(200);
        assertThat(page.uri().toString()).endsWith("/login?logout");
        assertThat(page.body()).contains("You have been signed out").doesNotContain("<form");
        assertThat(SIGN_INS_STARTED).hasValue(0);

        Matcher link = Pattern.compile("href=\"([^\"]+)\"").matcher(page.body());
        assertThat(link.find()).isTrue();
        HttpResponse<String> form = browser.open(URI.create(link.group(1)));
        assertSignInPage(form);
        assertThat(browser.signIn(form, username, PASSWORD)).startsWith(CALLBACK + "?code=");
        assertThat(SIGN_INS_STARTED).hasValue(1);
    }

    private static void assertSignInPage(final HttpResponse<String> response) {
        assertThat(response.statusCode()).as("%s", response.uri()).isEqualTo(200);
        assertThat(response.body()).contains("name=\"username\"", "name=\"_csrf\"");
    }

    private static String authorize() {
        return "http://127.0.0.1:"
                + servicePort
                + "/oauth2/authorize?response_type=code&client_id=direct-app&scope=openid"
                + "&prompt=login&state=s1&redirect_uri="
                + CALLBACK
                + "&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
                + "&code_challenge_method=S256";
    }

    private String newUser() {
        String username = "direct-" + UUID.randomUUID().toString().substring(0, 8);
        UserDto user = new UserDto();
        user.setUsername(username);
        user.setPassword(PASSWORD);
        user.setEmailAddress(username + "@example.com");
        user.setRoles(Set.of(Role.ROLE_USER));
        userService.createUser(user);
        return username;
    }

    /** Follows redirects as a browser does, and stops at the application's callback. */
    private final class Browser {

        private final HttpClient client;

        Browser(final boolean keepsCookies) {
            client =
                    HttpClient.newBuilder()
                            .cookieHandler(
                                    new CookieManager(
                                            null,
                                            keepsCookies
                                                    ? CookiePolicy.ACCEPT_ALL
                                                    : CookiePolicy.ACCEPT_NONE))
                            .build();
        }

        HttpResponse<String> open(final String path) throws Exception {
            return open(URI.create("http://127.0.0.1:" + port + path));
        }

        HttpResponse<String> open(final URI address) throws Exception {
            return follow(send(HttpRequest.newBuilder(address).GET()));
        }

        /** Submits the form and returns the page it leads to. */
        HttpResponse<String> submit(
                final HttpResponse<String> page, final String username, final String password)
                throws Exception {
            return follow(post(page, username, password));
        }

        /** Submits the form and returns the application's callback address it leads to. */
        String signIn(final HttpResponse<String> page, final String username, final String password)
                throws Exception {
            HttpResponse<String> last = submit(page, username, password);
            return last.headers()
                    .firstValue("Location")
                    .orElse(last.statusCode() + " at " + last.uri() + "\n" + last.body());
        }

        /** Exchanges the code of a callback address, as the application does. */
        String idToken(final String callback) throws Exception {
            Matcher code = Pattern.compile("[?&]code=([^&]+)").matcher(callback);
            assertThat(code.find()).as(callback).isTrue();
            String form =
                    "grant_type=authorization_code&client_id=direct-app&code="
                            + code.group(1)
                            + "&redirect_uri="
                            + encode(CALLBACK)
                            + "&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
            HttpResponse<String> tokens =
                    send(
                            HttpRequest.newBuilder(
                                            URI.create(
                                                    "http://127.0.0.1:" + port + "/oauth2/token"))
                                    .header("Content-Type", "application/x-www-form-urlencoded")
                                    .POST(HttpRequest.BodyPublishers.ofString(form)));
            Matcher token = Pattern.compile("\"id_token\":\"([^\"]+)\"").matcher(tokens.body());
            assertThat(token.find()).as(tokens.body()).isTrue();
            return token.group(1);
        }

        private HttpResponse<String> post(
                final HttpResponse<String> page, final String username, final String password)
                throws Exception {
            Matcher csrf = CSRF_FIELD.matcher(page.body());
            assertThat(csrf.find()).isTrue();
            return post(page.uri(), csrf.group(1), username, password);
        }

        private HttpResponse<String> post(
                final URI page, final String csrf, final String username, final String password)
                throws Exception {
            String form =
                    "_csrf="
                            + encode(csrf)
                            + "&username="
                            + encode(username)
                            + "&password="
                            + encode(password);
            return send(
                    HttpRequest.newBuilder(page.resolve("/login"))
                            .header("Content-Type", "application/x-www-form-urlencoded")
                            .POST(HttpRequest.BodyPublishers.ofString(form)));
        }

        private HttpResponse<String> follow(final HttpResponse<String> first) throws Exception {
            HttpResponse<String> response = first;
            for (int i = 0; i < MAX_REDIRECTS; i++) {
                String location = response.headers().firstValue("Location").orElse(null);
                if (location == null || location.startsWith(CALLBACK)) {
                    return response;
                }
                response = send(HttpRequest.newBuilder(response.uri().resolve(location)).GET());
            }
            throw new AssertionError("Endless redirect, last to " + response.uri());
        }

        private HttpResponse<String> send(final HttpRequest.Builder request) throws Exception {
            return client.send(
                    request.header("Accept", "text/html").build(),
                    HttpResponse.BodyHandlers.ofString());
        }

        private static String encode(final String value) {
            return URLEncoder.encode(value, StandardCharsets.UTF_8);
        }
    }
}

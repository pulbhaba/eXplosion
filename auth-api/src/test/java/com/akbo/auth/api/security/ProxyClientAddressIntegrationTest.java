package com.akbo.auth.api.security;

import static org.assertj.core.api.Assertions.assertThat;
import jakarta.servlet.Filter;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.core.Ordered;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.TestPropertySource;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

/**
 * The client address used by the rate limit comes from X-Forwarded-For only when the immediate peer
 * is a trusted proxy (server.tomcat.remoteip.internal-proxies). Runs over real HTTP because
 * Tomcat's RemoteIpValve is not part of MockMvc. Requests come from 127.0.0.1.
 */
class ProxyClientAddressIntegrationTest {

    private static final String ADDRESS_HEADER = "X-Test-Client-Address";
    private static final String LIMITED_PATH = "/public/user/nobody/reset-password";

    /** Echoes the request's client address, as the rate limit sees it, in a response header. */
    @TestConfiguration
    static class EchoClientAddress {
        @Bean
        FilterRegistrationBean<Filter> clientAddressEcho() {
            FilterRegistrationBean<Filter> registration =
                    new FilterRegistrationBean<>(
                            (request, response, chain) -> {
                                ((jakarta.servlet.http.HttpServletResponse) response)
                                        .setHeader(ADDRESS_HEADER, request.getRemoteAddr());
                                chain.doFilter(request, response);
                            });
            registration.setOrder(Ordered.HIGHEST_PRECEDENCE);
            return registration;
        }
    }

    abstract static class RealHttp {
        @LocalServerPort int port;
        private final HttpClient client = HttpClient.newHttpClient();

        HttpResponse<String> get(String path, String forwardedFor) throws Exception {
            return forwardedFor == null
                    ? get(path, new String[0])
                    : get(path, "X-Forwarded-For", forwardedFor);
        }

        HttpResponse<String> get(String path, String... headers) throws Exception {
            HttpRequest.Builder request =
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).GET();
            if (headers.length > 0) {
                request.headers(headers);
            }
            return client.send(request.build(), HttpResponse.BodyHandlers.ofString());
        }

        String clientAddress(String forwardedFor) throws Exception {
            return get("/login", forwardedFor).headers().firstValue(ADDRESS_HEADER).orElseThrow();
        }

        int limitedStatus(String forwardedFor) throws Exception {
            return get(LIMITED_PATH, forwardedFor).statusCode();
        }
    }

    /** Default setting: loopback is the trusted proxy. */
    @Nested
    @SpringBootTest(
            webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
            classes = {com.akbo.auth.api.AuthApplication.class, EchoClientAddress.class})
    @TestPropertySource(
            locations = "classpath:application-test.properties",
            properties = {
                "spring.datasource.url=jdbc:h2:mem:proxy-trusted;DB_CLOSE_DELAY=-1;MODE=MYSQL",
                "app.auth.rate-limit.max-requests=2"
            })
    @DirtiesContext
    class FromTrustedProxy extends RealHttp {

        @Test
        void usesTheRightMostUntrustedForwardedAddress() throws Exception {
            assertThat(clientAddress("198.51.100.7")).isEqualTo("198.51.100.7");
            // A client-supplied entry left of the real client is ignored, as are trusted hops
            assertThat(clientAddress("203.0.113.66, 198.51.100.7")).isEqualTo("198.51.100.7");
            assertThat(clientAddress("198.51.100.7, 127.0.0.5")).isEqualTo("198.51.100.7");
            // Without the header the proxy itself is the client
            assertThat(clientAddress(null)).isEqualTo("127.0.0.1");
        }

        @Test
        void forwardedHostAndPortAreIgnoredButSchemeIsUsed() throws Exception {
            HttpResponse<String> response =
                    get(
                            "/oauth2/authorize?response_type=code&client_id=albedo-mobile&scope=read"
                                + "&redirect_uri=org.akbo.albedo.novels:/oauth2redirect"
                                + "&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
                                + "&code_challenge_method=S256",
                            "X-Forwarded-Proto",
                            "https",
                            "X-Forwarded-Host",
                            "evil.example",
                            "X-Forwarded-Port",
                            "8443");

            assertThat(response.statusCode()).isEqualTo(302);
            URI location = URI.create(response.headers().firstValue("Location").orElseThrow());
            assertThat(location.getScheme()).isEqualTo("https");
            assertThat(location.getHost()).isEqualTo("127.0.0.1");
            assertThat(location.getPort()).isNotEqualTo(8443);
        }

        @Test
        void clientsBehindTheProxyGetSeparateWindows() throws Exception {
            assertThat(limitedStatus("198.51.100.1")).isEqualTo(200);
            assertThat(limitedStatus("198.51.100.1")).isEqualTo(200);
            assertThat(limitedStatus("198.51.100.1")).isEqualTo(429);

            // Another client through the same proxy still has its own window
            assertThat(limitedStatus("198.51.100.2")).isEqualTo(200);
            // Prepending a fake address does not give the first client a new window
            assertThat(limitedStatus("203.0.113.9, 198.51.100.1")).isEqualTo(429);
        }
    }

    /** The peer (127.0.0.1) is not a trusted proxy, so forwarded headers are ignored. */
    @Nested
    @SpringBootTest(
            webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
            classes = {com.akbo.auth.api.AuthApplication.class, EchoClientAddress.class})
    @TestPropertySource(
            locations = "classpath:application-test.properties",
            properties = {
                "spring.datasource.url=jdbc:h2:mem:proxy-untrusted;DB_CLOSE_DELAY=-1;MODE=MYSQL",
                "app.auth.rate-limit.max-requests=2",
                "server.tomcat.remoteip.internal-proxies=192\\.0\\.2\\.1"
            })
    @DirtiesContext
    class FromUntrustedPeer extends RealHttp {

        @Test
        void spoofedForwardedForIsIgnored() throws Exception {
            assertThat(clientAddress("198.51.100.7")).isEqualTo("127.0.0.1");

            assertThat(limitedStatus("198.51.100.1")).isEqualTo(200);
            assertThat(limitedStatus("198.51.100.2")).isEqualTo(200);
            // A new spoofed address each time still counts against the peer's own window
            assertThat(limitedStatus("198.51.100.3")).isEqualTo(429);
        }
    }
}

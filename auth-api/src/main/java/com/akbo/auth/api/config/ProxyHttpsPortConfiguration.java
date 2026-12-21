package com.akbo.auth.api.config;

import lombok.extern.slf4j.Slf4j;
import org.apache.catalina.valves.RemoteIpValve;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.web.embedded.tomcat.TomcatServletWebServerFactory;
import org.springframework.boot.web.server.WebServerFactoryCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;

import java.net.URI;

/**
 * Keeps the issuer's public HTTPS port on requests that a trusted proxy forwards as HTTPS.
 *
 * <p>Tomcat's {@link RemoteIpValve} gives such a request the port of its {@code X-Forwarded-Port}
 * header, which is ignored here (see {@code application.properties}), or else 443. Spring Security
 * builds the login redirect and the saved {@code /oauth2/authorize} request from that port, so
 * behind a proxy on another port (for example {@code https://auth.example:8443}) the browser was
 * sent to port 443. When {@code app.auth.issuer} is {@code https} with an explicit port, the valve
 * uses that port instead. Forwarded host and port headers stay ignored; other issuers keep 443.
 *
 * <p>The port applies to every request forwarded as HTTPS, including those through another trusted
 * proxy on 443 (the frontend's {@code /api} proxy). That path only serves token and API calls,
 * which do not redirect; its redirects would also lack the stripped {@code /api} prefix, so the
 * browser-facing flows (authorize, login, MFA) belong on the issuer's origin anyway.
 */
@Slf4j
@Configuration
public class ProxyHttpsPortConfiguration {

    @Bean
    public WebServerFactoryCustomizer<TomcatServletWebServerFactory> proxyHttpsPortCustomizer(
            @Value("${app.auth.issuer:http://localhost:8080}") final String issuer) {
        return new IssuerHttpsPortCustomizer(issuerHttpsPort(issuer));
    }

    /** The issuer's explicit port when it is an {@code https} URL, else -1. */
    static int issuerHttpsPort(final String issuer) {
        try {
            final URI uri = URI.create(issuer.trim());
            return "https".equalsIgnoreCase(uri.getScheme()) ? uri.getPort() : -1;
        } catch (IllegalArgumentException ex) {
            return -1;
        }
    }

    /** Runs after Spring Boot's own customizer, which adds the remote IP valve. */
    static final class IssuerHttpsPortCustomizer
            implements WebServerFactoryCustomizer<TomcatServletWebServerFactory>, Ordered {

        private final int httpsPort;

        IssuerHttpsPortCustomizer(final int httpsPort) {
            this.httpsPort = httpsPort;
        }

        @Override
        public void customize(final TomcatServletWebServerFactory factory) {
            if (httpsPort <= 0) {
                return;
            }
            factory.getEngineValves().stream()
                    .filter(RemoteIpValve.class::isInstance)
                    .map(RemoteIpValve.class::cast)
                    .forEach(
                            valve -> {
                                valve.setHttpsServerPort(httpsPort);
                                log.info(
                                        "Requests forwarded as HTTPS use the issuer port {}.",
                                        httpsPort);
                            });
        }

        @Override
        public int getOrder() {
            return Ordered.LOWEST_PRECEDENCE;
        }
    }
}

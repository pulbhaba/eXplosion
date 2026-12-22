package com.akbo.auth.api.config;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import java.util.List;

/**
 * The CORS policy of every security filter chain: only the origins in {@code
 * app.auth.cors.allowed-origins} may make cross-origin requests. A request whose {@code Origin} is
 * not listed is refused with 403 and gets no {@code Access-Control-Allow-Origin} header.
 * Credentials (cookies) are never allowed cross-origin; API calls carry bearer tokens.
 */
@Configuration
@EnableConfigurationProperties(CorsProperties.class)
public class CorsAllowlistConfiguration {

    /**
     * Why a wildcard origin fails startup in production. {@link ProductionReadinessCheck} reports
     * the same text, so there is one message for this rule.
     */
    static final String WILDCARD_IN_PRODUCTION =
            "app.auth.cors.allowed-origins (APP_AUTH_CORS_ALLOWED_ORIGINS) must not contain the"
                    + " wildcard '*' when the prod profile is active; list the allowed origins"
                    + " instead";

    @Bean
    public CorsConfigurationSource corsConfigurationSource(
            final CorsProperties properties, final Environment environment) {
        return corsConfigurationSource(
                properties, environment.acceptsProfiles(Profiles.of("prod")));
    }

    /**
     * Builds the policy from the properties.
     *
     * @param production whether the {@code prod} profile is active; a wildcard origin then fails
     *     startup
     * @throws IllegalStateException when {@code production} is true and a wildcard origin is
     *     configured
     */
    static CorsConfigurationSource corsConfigurationSource(
            final CorsProperties properties, final boolean production) {
        List<String> origins =
                properties.getAllowedOrigins().stream()
                        .map(String::trim)
                        .filter(origin -> !origin.isEmpty())
                        .toList();
        if (production && origins.contains(CorsProperties.WILDCARD)) {
            throw new IllegalStateException(WILDCARD_IN_PRODUCTION);
        }
        CorsConfiguration configuration = new CorsConfiguration();
        configuration.setAllowedOrigins(origins);
        configuration.setAllowedMethods(properties.getAllowedMethods());
        configuration.setAllowedHeaders(properties.getAllowedHeaders());
        configuration.setAllowCredentials(false);
        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", configuration);
        return source;
    }
}

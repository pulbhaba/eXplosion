package com.akbo.auth.api.config;

import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.ArrayList;
import java.util.List;

/**
 * Cross-origin (CORS) access, bound from {@code app.auth.cors.*}. It applies to every endpoint.
 *
 * <p>No origin is allowed by default: a browser page served from another origin can call the
 * service only when its origin is listed in {@code allowed-origins}. A wildcard ({@code *}) allows
 * every origin; it is refused when the {@code prod} profile is active.
 */
@Getter
@Setter
@ConfigurationProperties(prefix = "app.auth.cors")
public class CorsProperties {

    /** The wildcard origin, which allows every origin. */
    public static final String WILDCARD = "*";

    /**
     * Origins allowed to make cross-origin requests, each as {@code scheme://host[:port]} (for
     * example {@code https://app.example.com}). Empty means none.
     */
    private List<String> allowedOrigins = new ArrayList<>();

    /** HTTP methods allowed in cross-origin requests. */
    private List<String> allowedMethods =
            new ArrayList<>(List.of("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"));

    /** Request headers allowed in cross-origin requests; {@code *} allows any header. */
    private List<String> allowedHeaders = new ArrayList<>(List.of(WILDCARD));
}

package com.akbo.auth.api.config;

import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;

/**
 * Email verification links ({@code app.auth.email-verification.*}); see
 * docs/07_Security_Considerations_v1.md, "Email verification".
 */
@Getter
@Setter
@ConfigurationProperties(prefix = "app.auth.email-verification")
public class EmailVerificationProperties {

    /** How long a verification link stays valid after it was sent. */
    private Duration tokenTtl = Duration.ofHours(24);

    /** Shortest time between two links requested by the same account. */
    private Duration resendInterval = Duration.ofMinutes(1);

    /**
     * The page the link opens; the token is appended as one more path segment. The page reads the
     * token from its URL and posts it to {@code POST /public/email-verification}.
     */
    private String linkBaseUrl = "https://example.com/verify-email";
}

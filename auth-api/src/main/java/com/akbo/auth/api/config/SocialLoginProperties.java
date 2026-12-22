package com.akbo.auth.api.config;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.HashMap;
import java.util.Map;
import java.util.Set;

@Data
@ConfigurationProperties(prefix = "app.auth.social-login")
public class SocialLoginProperties {

    /** Whether social login is enabled globally. */
    private boolean enabled = true;

    /** Configuration per provider. */
    private Map<String, ProviderProperties> providers = new HashMap<>();

    /** Registration ids whose {@code email_verified} claim is trusted unless configured. */
    private static final Set<String> TRUSTED_BY_DEFAULT = Set.of("google");

    /**
     * Whether the provider registered as {@code registrationId} is trusted to assert that a user's
     * email address is verified through its {@code email_verified} claim. Google is trusted by
     * default; every other provider (GitHub, Facebook, Microsoft and custom ones) is not, unless
     * {@code app.auth.social-login.providers.<id>.trust-email-verified=true} is set.
     */
    public boolean trustsEmailVerified(final String registrationId) {
        final ProviderProperties provider = providers.get(registrationId);
        if (provider != null && provider.getTrustEmailVerified() != null) {
            return provider.getTrustEmailVerified();
        }
        return TRUSTED_BY_DEFAULT.contains(registrationId);
    }

    @Data
    public static class ProviderProperties {
        /** Whether this provider is enabled. */
        private boolean enabled = true;

        /**
         * Whether the provider's {@code email_verified} claim is trusted; {@code null} uses the
         * default (true for Google only). Set it only for a provider that verifies addresses before
         * reporting {@code email_verified: true}.
         */
        private Boolean trustEmailVerified;
    }
}

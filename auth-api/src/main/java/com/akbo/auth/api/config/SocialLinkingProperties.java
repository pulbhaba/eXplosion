package com.akbo.auth.api.config;

import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * When a social-login identity that is not linked to an account yet may be linked to an existing
 * local account ({@code app.auth.social.linking-policy}); see docs/11_Social_Login_v1.md, "Account
 * linking policy".
 */
@Getter
@Setter
@ConfigurationProperties(prefix = "app.auth.social")
public class SocialLinkingProperties {

    private LinkingPolicy linkingPolicy = LinkingPolicy.VERIFIED_EMAIL;

    /** The configuration values are {@code never}, {@code verified-email} and so on. */
    public enum LinkingPolicy {
        /**
         * Never link automatically. A sign-in with an unlinked identity whose email address or name
         * matches an existing account is refused; only new accounts are created and linked.
         */
        NEVER,

        /**
         * Link when the provider asserts the email address is verified and the matching account has
         * verified the same address with this service. The default.
         */
        VERIFIED_EMAIL,

        /**
         * Link when the provider asserts the email address is verified and it is the matching
         * account's address, verified here or not. Closest to the behaviour before #93, which
         * linked on a matching name without any verification.
         */
        VERIFIED_PROVIDER_EMAIL
    }
}

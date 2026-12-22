package com.akbo.auth.api.mfa;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.core.env.Environment;

import java.util.Base64;

class MfaConfigurationTest {

    private static final byte[] KEY = new byte[32];
    private static final String KEY_BASE64 = Base64.getEncoder().encodeToString(KEY);

    /** Only the cipher bean, so the key handling is tested without a database. */
    @EnableConfigurationProperties(MfaProperties.class)
    static class CipherOnly {
        @Bean
        MfaSecretCipher mfaSecretCipher(final MfaProperties properties, final Environment env) {
            return new MfaConfiguration().mfaSecretCipher(properties, env);
        }
    }

    private final ApplicationContextRunner runner =
            new ApplicationContextRunner().withUserConfiguration(CipherOnly.class);

    @Test
    void resolveEncryptionKey_usesAValidConfiguredKey() {
        assertThat(MfaConfiguration.resolveEncryptionKey(" " + KEY_BASE64 + " ", false))
                .isEqualTo(KEY);
        assertThat(MfaConfiguration.resolveEncryptionKey(KEY_BASE64, true)).isEqualTo(KEY);
    }

    @Test
    void resolveEncryptionKey_failsWithoutAKeyOutsideDevAndTest() {
        assertThatThrownBy(() -> MfaConfiguration.resolveEncryptionKey(null, false))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("app.auth.mfa.encryption-key")
                .hasMessageContaining("is not set");
        assertThatThrownBy(() -> MfaConfiguration.resolveEncryptionKey("  ", false))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void resolveEncryptionKey_failsWithAnInvalidKeyOutsideDevAndTest() {
        String shortKey = Base64.getEncoder().encodeToString(new byte[16]);

        assertThatThrownBy(() -> MfaConfiguration.resolveEncryptionKey(shortKey, false))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("32 bytes");
        assertThatThrownBy(() -> MfaConfiguration.resolveEncryptionKey("not base64!", false))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void resolveEncryptionKey_fallsBackToTheDevelopmentKeyInDevAndTest() {
        assertThat(MfaConfiguration.resolveEncryptionKey(null, true))
                .isEqualTo(MfaConfiguration.DEV_ONLY_ENCRYPTION_KEY)
                .hasSize(32);
    }

    @Test
    void resolveEncryptionKey_failsWithAnInvalidKeyEvenInDevAndTest() {
        String shortKey = Base64.getEncoder().encodeToString(new byte[16]);

        assertThatThrownBy(() -> MfaConfiguration.resolveEncryptionKey("not base64!", true))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("32 bytes");
        assertThatThrownBy(() -> MfaConfiguration.resolveEncryptionKey(shortKey, true))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(
                        () ->
                                MfaConfiguration.resolveEncryptionKey(
                                        "replace-with-base64-of-32-random-bytes", true))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void context_failsWithAnInvalidKeyInDevProfile() {
        runner.withPropertyValues(
                        "app.auth.mfa.encryption-key=replace-with-base64-of-32-random-bytes")
                .withInitializer(context -> context.getEnvironment().setActiveProfiles("dev"))
                .run(context -> assertThat(context).hasFailed());
    }

    @Test
    void blankKey_isTreatedAsMissing() {
        // Compose files pass APP_AUTH_MFA_ENCRYPTION_KEY="" when the key is not set.
        assertThat(MfaConfiguration.resolveEncryptionKey("", true))
                .isEqualTo(MfaConfiguration.DEV_ONLY_ENCRYPTION_KEY);
        assertThatThrownBy(() -> MfaConfiguration.resolveEncryptionKey("", false))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("is not set");

        ApplicationContextRunner blank = runner.withPropertyValues("app.auth.mfa.encryption-key=");
        blank.withInitializer(context -> context.getEnvironment().setActiveProfiles("dev"))
                .run(context -> assertThat(context).hasSingleBean(MfaSecretCipher.class));
        blank.withInitializer(context -> context.getEnvironment().setActiveProfiles("prod"))
                .run(context -> assertThat(context).hasFailed());
    }

    @Test
    void context_failsWithoutAKeyAndWithoutDevOrTestProfile() {
        runner.run(context -> assertThat(context).hasFailed());
        runner.withInitializer(context -> context.getEnvironment().setActiveProfiles("prod"))
                .run(context -> assertThat(context).hasFailed());
    }

    @Test
    void context_startsWithoutAKeyInDevOrTestProfile() {
        for (String profile : new String[] {"dev", "test"}) {
            runner.withInitializer(context -> context.getEnvironment().setActiveProfiles(profile))
                    .run(context -> assertThat(context).hasSingleBean(MfaSecretCipher.class));
        }
    }

    @Test
    void context_startsWithAConfiguredKey() {
        runner.withPropertyValues("app.auth.mfa.encryption-key=" + KEY_BASE64)
                .run(
                        context -> {
                            assertThat(context).hasSingleBean(MfaSecretCipher.class);
                            // Neutral default; the albedo profile sets "Albedo"
                            assertThat(context.getBean(MfaProperties.class).getIssuer())
                                    .isEqualTo("eXplosion");
                        });
    }
}

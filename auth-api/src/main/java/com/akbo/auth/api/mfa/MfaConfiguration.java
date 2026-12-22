package com.akbo.auth.api.mfa;

import com.akbo.auth.dao.repository.UserMfaRecoveryCodeRepository;
import com.akbo.auth.dao.repository.UserMfaRepository;
import com.akbo.auth.dao.repository.UserRepository;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.Base64;

/**
 * MFA beans. Self-contained so that a context without component scanning (such as the local user
 * command line) can {@code @Import} it.
 */
@Slf4j
@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(MfaProperties.class)
public class MfaConfiguration {

    /**
     * Publicly known key used only when no valid key is configured and the {@code dev} or {@code
     * test} profile is active. Secrets encrypted with it are not protected.
     */
    static final byte[] DEV_ONLY_ENCRYPTION_KEY =
            "dev-only-mfa-key-do-not-use-prod".getBytes(StandardCharsets.US_ASCII);

    @Bean
    public MfaSecretCipher mfaSecretCipher(
            final MfaProperties properties, final Environment environment) {
        boolean devOrTest = environment.acceptsProfiles(Profiles.of("dev | test"));
        return new MfaSecretCipher(
                resolveEncryptionKey(properties.getEncryptionKey(), devOrTest), new SecureRandom());
    }

    @Bean
    public MfaService mfaService(
            final UserRepository userRepository,
            final UserMfaRepository userMfaRepository,
            final UserMfaRecoveryCodeRepository recoveryCodeRepository,
            final MfaSecretCipher mfaSecretCipher,
            final MfaProperties properties,
            final ObjectProvider<Clock> clock) {
        return new MfaServiceImpl(
                userRepository,
                userMfaRepository,
                recoveryCodeRepository,
                mfaSecretCipher,
                properties.getIssuer(),
                clock.getIfUnique(Clock::systemUTC),
                new SecureRandom());
    }

    /**
     * Decodes the configured key. A missing or blank key falls back to the development key when
     * {@code devOrTest} is set; a key that is set but invalid always fails, whatever the profile,
     * so a mistyped or placeholder key is never silently replaced by the public development key.
     *
     * @throws IllegalStateException when the key is set but is not the Base64 encoding of 32 bytes,
     *     or when it is missing outside {@code dev} and {@code test}
     */
    static byte[] resolveEncryptionKey(final String configured, final boolean devOrTest) {
        if (configured != null && !configured.isBlank()) {
            byte[] key = decode(configured.trim());
            if (key != null && key.length == MfaSecretCipher.KEY_LENGTH) {
                return key;
            }
            throw keyProblem("is not the Base64 encoding of 32 bytes");
        }
        if (devOrTest) {
            log.warn(
                    "app.auth.mfa.encryption-key is not set: using the publicly known development"
                            + " key. Never use the dev or test profile with real accounts.");
            return DEV_ONLY_ENCRYPTION_KEY.clone();
        }
        throw keyProblem("is not set");
    }

    /**
     * Whether {@code configured} is the Base64 encoding of the publicly known development key, for
     * example because it was copied from documentation or a development environment.
     */
    public static boolean isDevelopmentKey(final String configured) {
        if (configured == null || configured.isBlank()) {
            return false;
        }
        byte[] key = decode(configured.trim());
        return key != null && java.util.Arrays.equals(key, DEV_ONLY_ENCRYPTION_KEY);
    }

    private static IllegalStateException keyProblem(final String problem) {
        return new IllegalStateException(
                "app.auth.mfa.encryption-key (APP_AUTH_MFA_ENCRYPTION_KEY) "
                        + problem
                        + ". Set it to the Base64 encoding of 32 random bytes, for example the"
                        + " output of `openssl rand -base64 32`.");
    }

    private static byte[] decode(final String value) {
        try {
            return Base64.getDecoder().decode(value);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}

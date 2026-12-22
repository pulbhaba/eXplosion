package com.akbo.auth.api.security;

import com.akbo.auth.api.config.PasswordHashingProperties;
import com.akbo.auth.api.config.PasswordHashingProperties.Algorithm;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.DelegatingPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.HashMap;
import java.util.Map;

/**
 * Builds the password encoder from {@link PasswordHashingProperties}.
 *
 * <p>The encoder is a {@link DelegatingPasswordEncoder}: every hash carries its algorithm as a
 * prefix ({@code {argon2}...}, {@code {bcrypt}...}). New hashes use the configured algorithm.
 * Hashes of the other formats Spring Security knows keep verifying, and {@link
 * PasswordEncoder#upgradeEncoding} reports them, and hashes of the configured algorithm with weaker
 * parameters, as due for re-encoding.
 */
public final class PasswordHashing {

    /** Prefix id of Argon2 hashes. */
    public static final String ARGON2_ID = "argon2";

    /** Prefix id of BCrypt hashes. */
    public static final String BCRYPT_ID = "bcrypt";

    private static final String PREFIX = "app.auth.password-hashing.";

    private PasswordHashing() {}

    /**
     * The delegating encoder for the configured algorithm.
     *
     * @throws IllegalStateException when a parameter is out of range
     */
    public static PasswordEncoder encoder(final PasswordHashingProperties properties) {
        final Map<String, PasswordEncoder> encoders = new HashMap<>();
        encoders.put(ARGON2_ID, argon2(properties.getArgon2()));
        encoders.put(BCRYPT_ID, bcrypt(properties.getBcrypt()));
        final String idForEncode =
                properties.getAlgorithm() == Algorithm.BCRYPT ? BCRYPT_ID : ARGON2_ID;
        final DelegatingPasswordEncoder encoder =
                new DelegatingPasswordEncoder(idForEncode, encoders);
        // Any other format the previous default encoder read (pbkdf2, scrypt, ...) still verifies
        // and is re-encoded on the next sign-in; a hash without a prefix is still refused.
        encoder.setDefaultPasswordEncoderForMatches(
                PasswordEncoderFactories.createDelegatingPasswordEncoder());
        return encoder;
    }

    private static PasswordEncoder argon2(final PasswordHashingProperties.Argon2 argon2) {
        atLeast("argon2.iterations", argon2.getIterations(), 1);
        atLeast("argon2.parallelism", argon2.getParallelism(), 1);
        atLeast("argon2.memory-kib", argon2.getMemoryKib(), 8 * argon2.getParallelism());
        atLeast("argon2.salt-length", argon2.getSaltLength(), 8);
        atLeast("argon2.hash-length", argon2.getHashLength(), 16);
        return new Argon2PasswordEncoder(
                argon2.getSaltLength(),
                argon2.getHashLength(),
                argon2.getParallelism(),
                argon2.getMemoryKib(),
                argon2.getIterations());
    }

    private static PasswordEncoder bcrypt(final PasswordHashingProperties.Bcrypt bcrypt) {
        final int strength = bcrypt.getStrength();
        if (strength < 4 || strength > 31) {
            throw new IllegalStateException(
                    PREFIX + "bcrypt.strength must be between 4 and 31, was " + strength);
        }
        return new BCryptPasswordEncoder(strength);
    }

    private static void atLeast(final String name, final int value, final int minimum) {
        if (value < minimum) {
            throw new IllegalStateException(
                    PREFIX + name + " must be at least " + minimum + ", was " + value);
        }
    }
}

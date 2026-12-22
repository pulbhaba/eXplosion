package com.akbo.auth.api.config;

import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * How account passwords (and confidential client secrets) are hashed: {@code
 * app.auth.password-hashing.*}. New hashes use {@link #algorithm}; stored hashes of every supported
 * format keep verifying and are re-encoded with the configured algorithm and parameters on the next
 * successful sign-in. See {@code docs/07_Security_Considerations_v1.md}, "Password storage".
 */
@Getter
@Setter
@ConfigurationProperties(prefix = "app.auth.password-hashing")
public class PasswordHashingProperties {

    /** Algorithm for new hashes. */
    private Algorithm algorithm = Algorithm.ARGON2ID;

    private final Argon2 argon2 = new Argon2();

    private final Bcrypt bcrypt = new Bcrypt();

    /** Supported algorithms for new hashes. */
    public enum Algorithm {
        ARGON2ID,
        BCRYPT
    }

    /** Argon2id parameters. The defaults are the OWASP minimum (m=19 MiB, t=2, p=1). */
    @Getter
    @Setter
    public static class Argon2 {

        /** Memory cost in KiB. */
        private int memoryKib = 19456;

        /** Number of passes over the memory. */
        private int iterations = 2;

        /** Number of lanes. */
        private int parallelism = 1;

        /** Random salt length in bytes. */
        private int saltLength = 16;

        /** Hash length in bytes. */
        private int hashLength = 32;
    }

    /** BCrypt parameters. */
    @Getter
    @Setter
    public static class Bcrypt {

        /** Log2 of the number of rounds, 4 to 31. */
        private int strength = 12;
    }
}

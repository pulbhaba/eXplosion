package com.akbo.auth.api.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import com.akbo.auth.api.config.PasswordHashingProperties;
import com.akbo.auth.api.config.PasswordHashingProperties.Algorithm;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.MapConfigurationPropertySource;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.crypto.password.Pbkdf2PasswordEncoder;

import java.util.Map;

class PasswordHashingTest {

    private static final String PASSWORD = "CorrectHorse1!";

    @Test
    void defaults_encodeWithArgon2idAtTheDocumentedParameters() {
        PasswordEncoder encoder = PasswordHashing.encoder(new PasswordHashingProperties());

        String hash = encoder.encode(PASSWORD);

        assertThat(hash).startsWith("{argon2}$argon2id$v=19$m=19456,t=2,p=1$");
        assertThat(encoder.matches(PASSWORD, hash)).isTrue();
        assertThat(encoder.matches("wrong", hash)).isFalse();
        assertThat(encoder.upgradeEncoding(hash)).isFalse();
    }

    @Test
    void earlierDefaultBcryptHash_verifiesAndIsDueForUpgrade() {
        PasswordEncoder encoder = PasswordHashing.encoder(new PasswordHashingProperties());
        // What the service stored before: Spring's default delegating encoder, bcrypt cost 10
        String legacy = PasswordEncoderFactories.createDelegatingPasswordEncoder().encode(PASSWORD);
        assertThat(legacy).startsWith("{bcrypt}$2a$10$");

        assertThat(encoder.matches(PASSWORD, legacy)).isTrue();
        assertThat(encoder.matches("wrong", legacy)).isFalse();
        assertThat(encoder.upgradeEncoding(legacy)).isTrue();
    }

    @Test
    void argon2HashWithWeakerParameters_isDueForUpgrade() {
        PasswordEncoder encoder = PasswordHashing.encoder(new PasswordHashingProperties());
        String weaker =
                "{argon2}"
                        + Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8().encode(PASSWORD);

        assertThat(encoder.matches(PASSWORD, weaker)).isTrue();
        assertThat(encoder.upgradeEncoding(weaker)).isTrue();
    }

    @Test
    void otherLegacyFormats_stillVerifyAndAreDueForUpgrade() {
        PasswordEncoder encoder = PasswordHashing.encoder(new PasswordHashingProperties());
        String pbkdf2 =
                "{pbkdf2@SpringSecurity_v5_8}"
                        + Pbkdf2PasswordEncoder.defaultsForSpringSecurity_v5_8().encode(PASSWORD);

        assertThat(encoder.matches(PASSWORD, pbkdf2)).isTrue();
        assertThat(encoder.matches("wrong", pbkdf2)).isFalse();
        assertThat(encoder.upgradeEncoding(pbkdf2)).isTrue();
    }

    @Test
    void bcryptAlgorithm_encodesWithTheConfiguredStrength_andReadsArgon2() {
        PasswordHashingProperties properties = new PasswordHashingProperties();
        properties.setAlgorithm(Algorithm.BCRYPT);
        properties.getBcrypt().setStrength(11);
        PasswordEncoder encoder = PasswordHashing.encoder(properties);
        String argon2 = PasswordHashing.encoder(new PasswordHashingProperties()).encode(PASSWORD);

        String hash = encoder.encode(PASSWORD);

        assertThat(hash).startsWith("{bcrypt}$2a$11$");
        assertThat(encoder.upgradeEncoding(hash)).isFalse();
        assertThat(encoder.upgradeEncoding("{bcrypt}" + new BCryptPasswordEncoder(10).encode("x")))
                .isTrue();
        assertThat(encoder.matches(PASSWORD, argon2)).isTrue();
        assertThat(encoder.upgradeEncoding(argon2)).isTrue();
    }

    @Test
    void binding_readsTheConfiguredValues() {
        PasswordHashingProperties properties =
                new Binder(
                                new MapConfigurationPropertySource(
                                        Map.of(
                                                "app.auth.password-hashing.algorithm", "bcrypt",
                                                "app.auth.password-hashing.argon2.memory-kib",
                                                        "65536",
                                                "app.auth.password-hashing.argon2.iterations", "3",
                                                "app.auth.password-hashing.argon2.parallelism", "2",
                                                "app.auth.password-hashing.bcrypt.strength", "13")))
                        .bindOrCreate("app.auth.password-hashing", PasswordHashingProperties.class);

        assertThat(properties.getAlgorithm()).isEqualTo(Algorithm.BCRYPT);
        assertThat(properties.getArgon2().getMemoryKib()).isEqualTo(65536);
        assertThat(properties.getArgon2().getIterations()).isEqualTo(3);
        assertThat(properties.getArgon2().getParallelism()).isEqualTo(2);
        assertThat(properties.getBcrypt().getStrength()).isEqualTo(13);
    }

    @Test
    void invalidParameters_failWithThePropertyName() {
        PasswordHashingProperties bcrypt = new PasswordHashingProperties();
        bcrypt.getBcrypt().setStrength(3);
        assertThatThrownBy(() -> PasswordHashing.encoder(bcrypt))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("app.auth.password-hashing.bcrypt.strength");

        PasswordHashingProperties memory = new PasswordHashingProperties();
        memory.getArgon2().setParallelism(4);
        memory.getArgon2().setMemoryKib(16);
        assertThatThrownBy(() -> PasswordHashing.encoder(memory))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("app.auth.password-hashing.argon2.memory-kib");

        PasswordHashingProperties iterations = new PasswordHashingProperties();
        iterations.getArgon2().setIterations(0);
        assertThatThrownBy(() -> PasswordHashing.encoder(iterations))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("app.auth.password-hashing.argon2.iterations");
    }
}

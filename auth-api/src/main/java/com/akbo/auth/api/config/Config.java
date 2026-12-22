package com.akbo.auth.api.config;

import com.akbo.auth.api.security.PasswordHashing;
import com.akbo.auth.util.PasswordTools;
import lombok.extern.slf4j.Slf4j;
import org.modelmapper.ModelMapper;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.time.Clock;

import javax.crypto.SecretKey;

@Slf4j
@Configuration
@EnableConfigurationProperties(PasswordHashingProperties.class)
public class Config {

    @Value("${spring.security.client.secret}")
    private String encryptSecret;

    @Value("${spring.security.client.salt}")
    private String encryptSalt;

    @Bean
    public ModelMapper getModelMapper() {
        log.info("Model mapper bean is creating.");
        return new ModelMapper();
    }

    /**
     * AES key that encrypts and decrypts password-reset link tokens ({@code PasswordServiceImpl}).
     * It is derived from {@code spring.security.client.secret} and {@code
     * spring.security.client.salt} and has nothing to do with JWTs, which are signed and verified
     * with the RSA keys of {@link JwtSigningKeyConfiguration} only.
     */
    @Bean
    public SecretKey passwordResetLinkKey() {
        log.info("Password reset link encryption key is being derived.");
        return PasswordTools.getKeyFromPassword(encryptSecret, encryptSalt);
    }

    /**
     * Hashes account passwords and confidential client secrets with the algorithm configured in
     * {@code app.auth.password-hashing.*} (Argon2id by default). Stored hashes of the other
     * supported formats keep verifying; see {@link PasswordHashing}.
     */
    @Bean
    public PasswordEncoder passwordEncoder(final PasswordHashingProperties passwordHashing) {
        return PasswordHashing.encoder(passwordHashing);
    }

    @Bean
    public Clock clock() {
        return Clock.systemUTC();
    }
}

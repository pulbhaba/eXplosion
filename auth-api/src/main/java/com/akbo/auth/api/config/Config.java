package com.akbo.auth.api.config;

import com.akbo.auth.util.PasswordTools;
import lombok.extern.slf4j.Slf4j;
import org.modelmapper.ModelMapper;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.time.Clock;

import javax.crypto.SecretKey;

@Slf4j
@Configuration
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

    @Bean
    public Clock clock() {
        return Clock.systemUTC();
    }
}

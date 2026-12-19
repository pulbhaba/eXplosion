package com.akbo.auth.api.config;

import com.akbo.auth.api.jose.JwtSigningKeyLoader;
import com.akbo.auth.api.jose.JwtSigningKeys;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;

/**
 * JWT keys: the configured RSA key signs tokens; the JWKS endpoint and the token decoder also
 * accept the previous key during a rotation.
 */
@Configuration
@EnableConfigurationProperties(JwtSigningKeyProperties.class)
public class JwtSigningKeyConfiguration {

    @Bean
    public JwtSigningKeys jwtSigningKeys(
            final JwtSigningKeyProperties properties, final Environment environment) {
        return new JwtSigningKeyLoader(properties, environment.acceptsProfiles(Profiles.of("prod")))
                .load();
    }

    /** Verification keys, served at {@code /oauth2/jwks} (public parts only). */
    @Bean
    public JWKSource<SecurityContext> jwkSource(final JwtSigningKeys keys) {
        return new ImmutableJWKSet<>(keys.verificationKeySet());
    }

    /** Signs with the current key only, so a configured previous key is never used to sign. */
    @Bean
    public JwtEncoder jwtEncoder(final JwtSigningKeys keys) {
        return new NimbusJwtEncoder(new ImmutableJWKSet<>(keys.signingKeySet()));
    }
}

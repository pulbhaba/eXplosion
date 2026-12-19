package com.akbo.auth.api.config;

import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * RSA key used to sign access and ID tokens.
 *
 * <p>The current key comes from {@code rsa-private-key} (inline PEM) or {@code
 * rsa-private-key-file} (path to a PEM file); setting both is an error. Without either, startup
 * fails unless {@code generate-if-missing} is {@code true} (local development only, ignored in the
 * {@code prod} profile): a key is then generated once and kept in {@code generated-key-file}.
 *
 * <p>An optional previous key ({@code previous-rsa-key} or {@code previous-rsa-key-file}, private
 * or public PEM) is published in the JWKS so tokens it signed stay valid during a rotation; it is
 * never used to sign.
 */
@Getter
@Setter
@ConfigurationProperties(prefix = "app.auth.jwt")
public class JwtSigningKeyProperties {
    private String rsaPrivateKey;
    private String rsaPrivateKeyFile;
    private String previousRsaKey;
    private String previousRsaKeyFile;
    private boolean generateIfMissing;
    private String generatedKeyFile = "./data/jwt-signing-key.pem";
}

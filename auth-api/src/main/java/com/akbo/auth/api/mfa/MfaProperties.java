package com.akbo.auth.api.mfa;

import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * MFA settings.
 *
 * <p>{@code encryption-key} is the Base64 encoding of the 32-byte AES-256 key that encrypts the
 * stored TOTP secrets. An invalid key always fails startup. A missing or blank key fails startup
 * too, unless the {@code dev} or {@code test} profile is active, where a fixed, publicly known
 * development key is used instead. {@code issuer} is the name authenticator apps show next to the
 * account.
 */
@Getter
@Setter
@ConfigurationProperties(prefix = "app.auth.mfa")
public class MfaProperties {
    private String encryptionKey;
    private String issuer = "eXplosion";
}

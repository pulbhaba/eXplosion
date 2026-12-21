package com.akbo.auth.api.mfa;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;

class MfaSecretCipherTest {

    private static final long USER = 42L;

    private final SecureRandom random = new SecureRandom();

    private byte[] newKey() {
        byte[] key = new byte[32];
        random.nextBytes(key);
        return key;
    }

    @Test
    void decrypt_returnsWhatWasEncrypted() {
        MfaSecretCipher cipher = new MfaSecretCipher(newKey(), random);
        byte[] secret = new byte[20];
        random.nextBytes(secret);

        String encrypted = cipher.encrypt(secret, USER);

        assertThat(Base64.getDecoder().decode(encrypted)).hasSize(12 + 20 + 16);
        assertThat(cipher.decrypt(encrypted, USER)).isEqualTo(secret);
    }

    @Test
    void encrypt_usesAFreshIvEachTime() {
        MfaSecretCipher cipher = new MfaSecretCipher(newKey(), random);
        byte[] secret = new byte[20];

        assertThat(cipher.encrypt(secret, USER)).isNotEqualTo(cipher.encrypt(secret, USER));
    }

    @Test
    void decrypt_detectsTampering() {
        MfaSecretCipher cipher = new MfaSecretCipher(newKey(), random);
        byte[] data = Base64.getDecoder().decode(cipher.encrypt(new byte[20], USER));
        data[data.length - 1] ^= 1;
        String tampered = Base64.getEncoder().encodeToString(data);

        assertThatThrownBy(() -> cipher.decrypt(tampered, USER))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void decrypt_failsWithAnotherKey() {
        String encrypted = new MfaSecretCipher(newKey(), random).encrypt(new byte[20], USER);
        MfaSecretCipher other = new MfaSecretCipher(newKey(), random);

        assertThatThrownBy(() -> other.decrypt(encrypted, USER))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void decrypt_rejectsMalformedValues() {
        MfaSecretCipher cipher = new MfaSecretCipher(newKey(), random);

        assertThatThrownBy(() -> cipher.decrypt("not base64!", USER))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> cipher.decrypt("AAAA", USER))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void constructor_requiresA32ByteKey() {
        assertThatThrownBy(() -> new MfaSecretCipher(new byte[16], random))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void decrypt_failsForAnotherAccount() {
        MfaSecretCipher cipher = new MfaSecretCipher(newKey(), random);
        String encrypted = cipher.encrypt(new byte[20], USER);

        assertThatThrownBy(() -> cipher.decrypt(encrypted, USER + 1))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void hashRecoveryCode_isKeyedHmacHexBoundToTheAccount() {
        byte[] key = newKey();
        MfaSecretCipher cipher = new MfaSecretCipher(key, random);
        String hash = cipher.hashRecoveryCode("abcdefgh23", USER);

        assertThat(hash)
                .hasSize(64)
                .matches("[0-9a-f]{64}")
                .isEqualTo(new MfaSecretCipher(key, random).hashRecoveryCode("abcdefgh23", USER))
                .isNotEqualTo(cipher.hashRecoveryCode("abcdefgh22", USER))
                .isNotEqualTo(cipher.hashRecoveryCode("abcdefgh23", USER + 1))
                .isNotEqualTo(
                        new MfaSecretCipher(newKey(), random).hashRecoveryCode("abcdefgh23", USER))
                .isNotEqualTo(sha256Hex("abcdefgh23"));
    }

    private static String sha256Hex(final String value) {
        try {
            return HexFormat.of()
                    .formatHex(
                            MessageDigest.getInstance("SHA-256")
                                    .digest(value.getBytes(StandardCharsets.US_ASCII)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}

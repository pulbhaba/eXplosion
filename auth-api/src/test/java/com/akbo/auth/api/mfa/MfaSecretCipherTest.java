package com.akbo.auth.api.mfa;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.util.Base64;

class MfaSecretCipherTest {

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

        String encrypted = cipher.encrypt(secret);

        assertThat(Base64.getDecoder().decode(encrypted)).hasSize(12 + 20 + 16);
        assertThat(cipher.decrypt(encrypted)).isEqualTo(secret);
    }

    @Test
    void encrypt_usesAFreshIvEachTime() {
        MfaSecretCipher cipher = new MfaSecretCipher(newKey(), random);
        byte[] secret = new byte[20];

        assertThat(cipher.encrypt(secret)).isNotEqualTo(cipher.encrypt(secret));
    }

    @Test
    void decrypt_detectsTampering() {
        MfaSecretCipher cipher = new MfaSecretCipher(newKey(), random);
        byte[] data = Base64.getDecoder().decode(cipher.encrypt(new byte[20]));
        data[data.length - 1] ^= 1;
        String tampered = Base64.getEncoder().encodeToString(data);

        assertThatThrownBy(() -> cipher.decrypt(tampered))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void decrypt_failsWithAnotherKey() {
        String encrypted = new MfaSecretCipher(newKey(), random).encrypt(new byte[20]);
        MfaSecretCipher other = new MfaSecretCipher(newKey(), random);

        assertThatThrownBy(() -> other.decrypt(encrypted))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void decrypt_rejectsMalformedValues() {
        MfaSecretCipher cipher = new MfaSecretCipher(newKey(), random);

        assertThatThrownBy(() -> cipher.decrypt("not base64!"))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> cipher.decrypt("AAAA")).isInstanceOf(IllegalStateException.class);
    }

    @Test
    void constructor_requiresA32ByteKey() {
        assertThatThrownBy(() -> new MfaSecretCipher(new byte[16], random))
                .isInstanceOf(IllegalArgumentException.class);
    }
}

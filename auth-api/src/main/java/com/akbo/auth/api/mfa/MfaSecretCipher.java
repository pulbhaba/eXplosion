package com.akbo.auth.api.mfa;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Encrypts TOTP secrets for storage with AES-256-GCM: a random 12-byte IV per encryption, stored as
 * {@code base64(iv || ciphertext-with-tag)}.
 */
public class MfaSecretCipher {

    static final int KEY_LENGTH = 32;

    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int IV_LENGTH = 12;
    private static final int TAG_BITS = 128;

    private final SecretKey key;
    private final SecureRandom random;

    public MfaSecretCipher(final byte[] key, final SecureRandom random) {
        if (key == null || key.length != KEY_LENGTH) {
            throw new IllegalArgumentException("The MFA encryption key must be 32 bytes");
        }
        this.key = new SecretKeySpec(key, "AES");
        this.random = random;
    }

    /** Encrypts {@code plaintext} with a fresh IV. */
    public String encrypt(final byte[] plaintext) {
        byte[] iv = new byte[IV_LENGTH];
        random.nextBytes(iv);
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
            byte[] ciphertext = cipher.doFinal(plaintext);
            return Base64.getEncoder()
                    .encodeToString(
                            ByteBuffer.allocate(IV_LENGTH + ciphertext.length)
                                    .put(iv)
                                    .put(ciphertext)
                                    .array());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("The MFA secret could not be encrypted", e);
        }
    }

    /**
     * Decrypts a value made by {@link #encrypt}.
     *
     * @throws IllegalStateException when the value is malformed, was tampered with or was encrypted
     *     with another key
     */
    public byte[] decrypt(final String encrypted) {
        try {
            byte[] data = Base64.getDecoder().decode(encrypted);
            if (data.length <= IV_LENGTH) {
                throw new IllegalStateException("The stored MFA secret is malformed");
            }
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(
                    Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, data, 0, IV_LENGTH));
            return cipher.doFinal(data, IV_LENGTH, data.length - IV_LENGTH);
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new IllegalStateException(
                    "The stored MFA secret could not be decrypted; is app.auth.mfa.encryption-key"
                            + " the key it was encrypted with?",
                    e);
        }
    }
}

package com.akbo.auth.api.mfa;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Cryptography keyed by {@code app.auth.mfa.encryption-key}.
 *
 * <p>Encrypts TOTP secrets for storage with AES-256-GCM: a random 12-byte IV per encryption, stored
 * as {@code base64(iv || ciphertext-with-tag)}. The account id is the additional authenticated
 * data, so a ciphertext only decrypts for the account it was made for and cannot be copied to
 * another row.
 *
 * <p>Hashes recovery codes with HMAC-SHA256 under a key derived from the same key, over the account
 * id and the code. Without the key, stored hashes cannot be checked offline, and equal codes of two
 * accounts give different hashes.
 */
public class MfaSecretCipher {

    static final int KEY_LENGTH = 32;

    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int IV_LENGTH = 12;
    private static final int TAG_BITS = 128;
    private static final String HMAC = "HmacSHA256";

    /** Label of the recovery code key derived from the configured key. */
    private static final byte[] RECOVERY_CODE_KEY_LABEL =
            "albedo-mfa-recovery-code-hmac-v1".getBytes(StandardCharsets.US_ASCII);

    private final SecretKey key;
    private final SecretKey recoveryCodeKey;
    private final SecureRandom random;

    public MfaSecretCipher(final byte[] key, final SecureRandom random) {
        if (key == null || key.length != KEY_LENGTH) {
            throw new IllegalArgumentException("The MFA encryption key must be 32 bytes");
        }
        this.key = new SecretKeySpec(key, "AES");
        this.recoveryCodeKey =
                new SecretKeySpec(
                        hmac(new SecretKeySpec(key, HMAC), RECOVERY_CODE_KEY_LABEL), HMAC);
        this.random = random;
    }

    /** Encrypts {@code plaintext} of account {@code userId} with a fresh IV. */
    public String encrypt(final byte[] plaintext, final long userId) {
        byte[] iv = new byte[IV_LENGTH];
        random.nextBytes(iv);
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
            cipher.updateAAD(accountId(userId));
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
     * Decrypts a value made by {@link #encrypt} for the same account.
     *
     * @throws IllegalStateException when the value is malformed, was tampered with, was encrypted
     *     with another key or belongs to another account
     */
    public byte[] decrypt(final String encrypted, final long userId) {
        try {
            byte[] data = Base64.getDecoder().decode(encrypted);
            if (data.length <= IV_LENGTH) {
                throw new IllegalStateException("The stored MFA secret is malformed");
            }
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(
                    Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, data, 0, IV_LENGTH));
            cipher.updateAAD(accountId(userId));
            return cipher.doFinal(data, IV_LENGTH, data.length - IV_LENGTH);
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new IllegalStateException(
                    "The stored MFA secret could not be decrypted; is app.auth.mfa.encryption-key"
                            + " the key it was encrypted with?",
                    e);
        }
    }

    /** HMAC-SHA256 (hex, 64 characters) of a normalised recovery code of account {@code userId}. */
    public String hashRecoveryCode(final String normalisedCode, final long userId) {
        return HexFormat.of()
                .formatHex(
                        hmac(
                                recoveryCodeKey,
                                ByteBuffer.allocate(Long.BYTES + normalisedCode.length())
                                        .put(accountId(userId))
                                        .put(normalisedCode.getBytes(StandardCharsets.US_ASCII))
                                        .array()));
    }

    private static byte[] accountId(final long userId) {
        return ByteBuffer.allocate(Long.BYTES).putLong(userId).array();
    }

    private static byte[] hmac(final SecretKey hmacKey, final byte[] data) {
        try {
            Mac mac = Mac.getInstance(HMAC);
            mac.init(hmacKey);
            return mac.doFinal(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA256 is not available", e);
        }
    }
}

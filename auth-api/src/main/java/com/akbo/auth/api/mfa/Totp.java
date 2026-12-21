package com.akbo.auth.api.mfa;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.OptionalLong;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** Time-based one-time passwords (RFC 6238) with HMAC-SHA1, 6 digits and a 30 second step. */
final class Totp {

    static final int DIGITS = 6;
    static final long PERIOD_SECONDS = 30;

    /** Steps accepted on each side of the current one, for clock drift. */
    static final int WINDOW = 1;

    private static final String HMAC_SHA1 = "HmacSHA1";
    private static final int[] POWERS = {
        1, 10, 100, 1_000, 10_000, 100_000, 1_000_000, 10_000_000, 100_000_000
    };

    private Totp() {}

    /** Time step that {@code instant} falls in. */
    static long step(final Instant instant) {
        return Math.floorDiv(instant.getEpochSecond(), PERIOD_SECONDS);
    }

    /**
     * Computes the {@code digits}-digit HOTP value (RFC 4226) of {@code key} for counter {@code
     * step}.
     */
    static String generate(final byte[] key, final long step, final int digits) {
        if (digits < 1 || digits >= POWERS.length) {
            throw new IllegalArgumentException("digits must be between 1 and 8");
        }
        byte[] hash;
        try {
            Mac mac = Mac.getInstance(HMAC_SHA1);
            mac.init(new SecretKeySpec(key, HMAC_SHA1));
            hash = mac.doFinal(ByteBuffer.allocate(Long.BYTES).putLong(step).array());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA1 is not available", e);
        }
        int offset = hash[hash.length - 1] & 0x0F;
        int binary =
                ((hash[offset] & 0x7F) << 24)
                        | ((hash[offset + 1] & 0xFF) << 16)
                        | ((hash[offset + 2] & 0xFF) << 8)
                        | (hash[offset + 3] & 0xFF);
        StringBuilder otp = new StringBuilder(Integer.toString(binary % POWERS[digits]));
        while (otp.length() < digits) {
            otp.insert(0, '0');
        }
        return otp.toString();
    }

    /**
     * Normalises a TOTP code (spaces removed); {@code null} when it is not exactly {@link #DIGITS}
     * ASCII digits.
     */
    static String normalise(final String code) {
        if (code == null) {
            return null;
        }
        String value = code.replace(" ", "");
        if (value.length() != DIGITS) {
            return null;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < '0' || c > '9') {
                return null;
            }
        }
        return value;
    }

    /**
     * Finds the step, within {@link #WINDOW} of {@code currentStep}, whose code equals {@code
     * code}, skipping steps at or before {@code lastUsedStep} (replay protection).
     *
     * @param code a normalised code (see {@link #normalise})
     * @param lastUsedStep the step of the last accepted code, or {@code null}
     * @return the matching step, or empty
     */
    static OptionalLong match(
            final byte[] key, final String code, final long currentStep, final Long lastUsedStep) {
        if (code == null) {
            return OptionalLong.empty();
        }
        byte[] given = code.getBytes(StandardCharsets.US_ASCII);
        for (long candidate = currentStep - WINDOW;
                candidate <= currentStep + WINDOW;
                candidate++) {
            if (lastUsedStep != null && candidate <= lastUsedStep) {
                continue;
            }
            byte[] expected = generate(key, candidate, DIGITS).getBytes(StandardCharsets.US_ASCII);
            if (MessageDigest.isEqual(expected, given)) {
                return OptionalLong.of(candidate);
            }
        }
        return OptionalLong.empty();
    }
}

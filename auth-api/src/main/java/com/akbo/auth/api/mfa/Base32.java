package com.akbo.auth.api.mfa;

import java.io.ByteArrayOutputStream;
import java.util.Locale;

/** Base32 (RFC 4648 alphabet) without padding, as used by authenticator apps for TOTP secrets. */
final class Base32 {

    static final String ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    /** Longest input accepted; TOTP secrets are 20 bytes, so this is far above any real use. */
    static final int MAX_BYTES = 1024;

    /** Base32 length of {@link #MAX_BYTES} bytes, plus room for padding. */
    static final int MAX_CHARACTERS = (MAX_BYTES * 8 + 4) / 5 + 8;

    private Base32() {}

    /**
     * Encodes {@code data} as upper-case Base32 without padding.
     *
     * @throws IllegalArgumentException when {@code data} is longer than {@link #MAX_BYTES}
     */
    static String encode(final byte[] data) {
        if (data.length > MAX_BYTES) {
            throw new IllegalArgumentException(
                    "Base32 input is longer than " + MAX_BYTES + " bytes");
        }
        StringBuilder out = new StringBuilder((data.length * 8 + 4) / 5);
        int buffer = 0;
        int bits = 0;
        for (byte b : data) {
            buffer = (buffer << 8) | (b & 0xFF);
            bits += 8;
            while (bits >= 5) {
                out.append(ALPHABET.charAt((buffer >> (bits - 5)) & 0x1F));
                bits -= 5;
            }
        }
        if (bits > 0) {
            out.append(ALPHABET.charAt((buffer << (5 - bits)) & 0x1F));
        }
        return out.toString();
    }

    /**
     * Decodes Base32, ignoring case and trailing {@code =} padding.
     *
     * @throws IllegalArgumentException for a character outside the alphabet, or when {@code text}
     *     is longer than {@link #MAX_CHARACTERS}
     */
    static byte[] decode(final String text) {
        if (text.length() > MAX_CHARACTERS) {
            throw new IllegalArgumentException(
                    "Base32 input is longer than " + MAX_CHARACTERS + " characters");
        }
        String value = text.toUpperCase(Locale.ROOT);
        int end = value.length();
        while (end > 0 && value.charAt(end - 1) == '=') {
            end--;
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream(end * 5 / 8);
        int buffer = 0;
        int bits = 0;
        for (int i = 0; i < end; i++) {
            int index = ALPHABET.indexOf(value.charAt(i));
            if (index < 0) {
                throw new IllegalArgumentException("Invalid Base32 character at index " + i);
            }
            buffer = (buffer << 5) | index;
            bits += 5;
            if (bits >= 8) {
                out.write((buffer >> (bits - 8)) & 0xFF);
                bits -= 8;
            }
        }
        return out.toByteArray();
    }
}

package com.akbo.auth.api.mfa;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;

/**
 * Single-use MFA recovery codes: {@code xxxxx-xxxxx} from the lower-case Base32 alphabet (50 bits
 * of entropy), stored as the SHA-256 hex hash of the normalised code.
 */
final class RecoveryCodes {

    static final int COUNT = 10;
    static final int GROUP_LENGTH = 5;

    private static final String ALPHABET = Base32.ALPHABET.toLowerCase(Locale.ROOT);
    private static final int LENGTH = GROUP_LENGTH * 2;

    private RecoveryCodes() {}

    /** {@link #COUNT} new codes, formatted for display. */
    static List<String> generate(final SecureRandom random) {
        List<String> codes = new ArrayList<>(COUNT);
        for (int i = 0; i < COUNT; i++) {
            StringBuilder code = new StringBuilder(LENGTH + 1);
            for (int j = 0; j < LENGTH; j++) {
                if (j == GROUP_LENGTH) {
                    code.append('-');
                }
                code.append(ALPHABET.charAt(random.nextInt(ALPHABET.length())));
            }
            codes.add(code.toString());
        }
        return codes;
    }

    /**
     * Normalises a recovery code (lower case, spaces and hyphens removed); {@code null} when it
     * cannot be a recovery code.
     */
    static String normalise(final String code) {
        if (code == null) {
            return null;
        }
        String value = code.toLowerCase(Locale.ROOT).replace(" ", "").replace("-", "");
        if (value.length() != LENGTH) {
            return null;
        }
        for (int i = 0; i < value.length(); i++) {
            if (ALPHABET.indexOf(value.charAt(i)) < 0) {
                return null;
            }
        }
        return value;
    }

    /** SHA-256 hex hash of a normalised code. */
    static String hash(final String normalisedCode) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of()
                    .formatHex(digest.digest(normalisedCode.getBytes(StandardCharsets.US_ASCII)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }
}

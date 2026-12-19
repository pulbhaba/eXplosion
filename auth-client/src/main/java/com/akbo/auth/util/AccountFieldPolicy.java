package com.akbo.auth.util;

import com.akbo.auth.exception.BadRequestException;

import java.util.regex.Pattern;

/**
 * Validation and normalisation of the profile fields an account owner can set: the display name,
 * first and last name, and email address. Every value is trimmed first; a value that is then empty
 * counts as unset ({@code null}) except for the email address, which cannot be cleared.
 */
public final class AccountFieldPolicy {

    public static final int DISPLAY_NAME_MAX_LENGTH = 50;
    public static final int PERSON_NAME_MAX_LENGTH = 100;
    public static final int EMAIL_ADDRESS_MAX_LENGTH = 254;

    private static final int ZERO_WIDTH_JOINER = 0x200D;
    private static final Pattern EMAIL_ADDRESS = Pattern.compile("^[^@\\s]+@[^@\\s]+$");

    private AccountFieldPolicy() {
        // Utility class.
    }

    /**
     * Returns the trimmed display name, or {@code null} when the value is missing or blank.
     *
     * @throws BadRequestException when the trimmed value is longer than {@value
     *     #DISPLAY_NAME_MAX_LENGTH} characters or contains a control or invisible formatting
     *     character
     */
    public static String displayName(final String value) {
        return optionalText("displayName", value, DISPLAY_NAME_MAX_LENGTH);
    }

    /**
     * Same rules as {@link #displayName(String)} for a first or last name, up to 100 characters.
     */
    public static String personName(final String field, final String value) {
        return optionalText(field, value, PERSON_NAME_MAX_LENGTH);
    }

    /**
     * Returns the trimmed email address.
     *
     * @throws BadRequestException when the value is missing, blank, too long or not an address
     */
    public static String emailAddress(final String value) {
        final String trimmed = value == null ? "" : value.strip();
        if (trimmed.isEmpty()
                || trimmed.length() > EMAIL_ADDRESS_MAX_LENGTH
                || hasDisallowedCharacter(trimmed)
                || !EMAIL_ADDRESS.matcher(trimmed).matches()) {
            throw new BadRequestException("emailAddress must be a valid email address.");
        }
        return trimmed;
    }

    private static String optionalText(final String field, final String value, final int maximum) {
        if (value == null) {
            return null;
        }
        final String trimmed = value.strip();
        if (trimmed.isEmpty()) {
            return null;
        }
        if (trimmed.codePointCount(0, trimmed.length()) > maximum) {
            throw new BadRequestException(field + " must be at most " + maximum + " characters.");
        }
        if (hasDisallowedCharacter(trimmed)) {
            throw new BadRequestException(
                    field + " must not contain control or invisible formatting characters.");
        }
        return trimmed;
    }

    /**
     * Characters that would break a one-line public label or let it pass as another: control
     * characters, line and paragraph separators, lone surrogates, and format characters (bidi
     * embeddings, overrides and isolates, zero-width spaces, the byte-order mark). A zero-width
     * joiner is kept when it joins two visible characters, so emoji sequences still work.
     */
    private static boolean hasDisallowedCharacter(final String value) {
        final int[] codePoints = value.codePoints().toArray();
        for (int index = 0; index < codePoints.length; index++) {
            final int type = Character.getType(codePoints[index]);
            if (type == Character.CONTROL
                    || type == Character.LINE_SEPARATOR
                    || type == Character.PARAGRAPH_SEPARATOR
                    || type == Character.SURROGATE) {
                return true;
            }
            if (type == Character.FORMAT && !isJoiningZwj(codePoints, index)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isJoiningZwj(final int[] codePoints, final int index) {
        return codePoints[index] == ZERO_WIDTH_JOINER
                && index > 0
                && index < codePoints.length - 1
                && Character.getType(codePoints[index - 1]) != Character.FORMAT
                && Character.getType(codePoints[index + 1]) != Character.FORMAT;
    }
}

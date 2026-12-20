package com.akbo.auth.util;

import com.akbo.auth.exception.BadRequestException;

import java.util.Arrays;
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

    private static final int ZERO_WIDTH_NON_JOINER = 0x200C;
    private static final int ZERO_WIDTH_JOINER = 0x200D;

    /**
     * Code points with canonical combining class 9 (virama), sorted. A joiner may follow one of
     * these whatever comes next. The JDK has no public combining-class lookup, so the list is fixed
     * here from Unicode 15.0 data (Python's {@code unicodedata.combining(c) == 9}, which
     * albedo-novels uses). The JVM's own character data may be older (Java 17 uses Unicode 13.0),
     * which is why the list is kept as code points rather than looked up at run time.
     */
    private static final int[] VIRAMAS = {
        0x094D, 0x09CD, 0x0A4D, 0x0ACD, 0x0B4D, 0x0BCD, 0x0C4D, 0x0CCD, 0x0D3B, 0x0D3C, 0x0D4D,
        0x0DCA, 0x0E3A, 0x0EBA, 0x0F84, 0x1039, 0x103A, 0x1714, 0x1715, 0x1734, 0x17D2, 0x1A60,
        0x1B44, 0x1BAA, 0x1BAB, 0x1BF2, 0x1BF3, 0x2D7F, 0xA806, 0xA82C, 0xA8C4, 0xA953, 0xA9C0,
        0xAAF6, 0xABED, 0x10A3F, 0x11046, 0x11070, 0x1107F, 0x110B9, 0x11133, 0x11134, 0x111C0,
        0x11235, 0x112EA, 0x1134D, 0x11442, 0x114C2, 0x115BF, 0x1163F, 0x116B6, 0x1172B, 0x11839,
        0x1193D, 0x1193E, 0x119E0, 0x11A34, 0x11A47, 0x11A99, 0x11C3F, 0x11D44, 0x11D45, 0x11D97,
        0x11F41, 0x11F42
    };

    /**
     * Default-ignorable or blank characters outside the C and Z categories: they draw nothing, so
     * they never count as a visible neighbour of a joiner.
     */
    private static final int[] INVISIBLE_FILLERS = {
        0x034F, // COMBINING GRAPHEME JOINER
        0x115F, // HANGUL CHOSEONG FILLER
        0x1160, // HANGUL JUNGSEONG FILLER
        0x2800, // BRAILLE PATTERN BLANK
        0x3164, // HANGUL FILLER
        0xFFA0, // HALFWIDTH HANGUL FILLER
    };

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
     * @throws BadRequestException when the value is missing, blank, too long, not an address, or
     *     contains any hidden character; unlike names, a zero-width joiner or non-joiner is never
     *     allowed, because it would make a look-alike of another address
     */
    public static String emailAddress(final String value) {
        final String trimmed = value == null ? "" : value.strip();
        if (trimmed.isEmpty()
                || trimmed.length() > EMAIL_ADDRESS_MAX_LENGTH
                || hasHiddenCharacter(trimmed)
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
     * Characters that would break a one-line public label or let it pass as another: control,
     * format, surrogate and private-use code points, and line and paragraph separators. Format
     * characters include bidi embeddings, overrides and isolates, zero-width spaces and the
     * byte-order mark.
     *
     * <p>The zero-width joiner (U+200D) and non-joiner (U+200C) are format characters too, but many
     * scripts need them inside words (Sinhala writes "ශ්‍රී" with a joiner after the al-lakuna,
     * Malayalam writes old-style chillu letters as a virama and a joiner at the end of a word) and
     * emoji sequences use the joiner. A joiner is accepted when it is not the first character and
     * either the character before it is a virama, or it is a ZWJ directly after a ZWNJ that follows
     * a virama (whatever comes next); or it sits between two visible characters. Every other joiner
     * is refused. This matches the albedo-novels rule ({@code has_disallowed_character}) with one
     * difference: code points the JVM's character data does not know (Unicode 13.0 on Java 17) are
     * not refused, and count as visible, so emoji added since then and their ZWJ sequences work.
     * albedo-novels, on newer Unicode data, still refuses unassigned code points.
     */
    private static boolean hasDisallowedCharacter(final String value) {
        final int[] codePoints = value.codePoints().toArray();
        for (int index = 0; index < codePoints.length; index++) {
            if (isHidden(codePoints[index]) && !isJoining(codePoints, index)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Strict check for values that never need a joiner, such as email addresses: any hidden code
     * point, ZWJ and ZWNJ included, is refused.
     */
    private static boolean hasHiddenCharacter(final String value) {
        return value.codePoints().anyMatch(AccountFieldPolicy::isHidden);
    }

    /**
     * Control, format, surrogate and private-use code points, and line and paragraph separators.
     * Unassigned code points are not included: the JVM's character data lags behind Unicode, so
     * newer characters would otherwise be refused.
     */
    private static boolean isHidden(final int codePoint) {
        final int type = Character.getType(codePoint);
        return type == Character.CONTROL
                || type == Character.FORMAT
                || type == Character.SURROGATE
                || type == Character.PRIVATE_USE
                || type == Character.LINE_SEPARATOR
                || type == Character.PARAGRAPH_SEPARATOR;
    }

    private static boolean isJoiner(final int codePoint) {
        return codePoint == ZERO_WIDTH_JOINER || codePoint == ZERO_WIDTH_NON_JOINER;
    }

    private static boolean isVirama(final int codePoint) {
        return Arrays.binarySearch(VIRAMAS, codePoint) >= 0;
    }

    private static boolean isVariationSelector(final int codePoint) {
        return (codePoint >= 0xFE00 && codePoint <= 0xFE0F)
                || (codePoint >= 0xE0100 && codePoint <= 0xE01EF)
                || (codePoint >= 0x180B && codePoint <= 0x180D)
                || codePoint == 0x180F;
    }

    /**
     * True when the code point at {@code index} draws something: a letter, mark, number,
     * punctuation or symbol. Whitespace, hidden characters and invisible fillers are not visible. A
     * variation selector is visible only when it modifies a visible character, so an emoji with
     * VS16 can still be joined.
     */
    private static boolean isVisibleAt(final int[] codePoints, final int index) {
        if (index < 0 || index >= codePoints.length) {
            return false;
        }
        final int codePoint = codePoints[index];
        if (isHidden(codePoint)
                || Character.getType(codePoint) == Character.SPACE_SEPARATOR
                || Arrays.binarySearch(INVISIBLE_FILLERS, codePoint) >= 0) {
            return false;
        }
        if (isVariationSelector(codePoint)) {
            return index > 0
                    && !isVariationSelector(codePoints[index - 1])
                    && isVisibleAt(codePoints, index - 1);
        }
        return true;
    }

    /** True when the code point at {@code index} is a ZWJ or ZWNJ the joiner rule accepts. */
    private static boolean isJoining(final int[] codePoints, final int index) {
        final int codePoint = codePoints[index];
        if (!isJoiner(codePoint) || index == 0) {
            return false;
        }
        final int previous = codePoints[index - 1];
        if (isVirama(previous)) {
            return true;
        }
        if (codePoint == ZERO_WIDTH_JOINER
                && previous == ZERO_WIDTH_NON_JOINER
                && index >= 2
                && isVirama(codePoints[index - 2])) {
            return true;
        }
        return isVisibleAt(codePoints, index - 1) && isVisibleAt(codePoints, index + 1);
    }
}

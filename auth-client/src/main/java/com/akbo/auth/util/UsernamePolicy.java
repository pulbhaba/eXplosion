package com.akbo.auth.util;

import com.akbo.auth.exception.BadRequestException;

import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * The rule every new username must meet. A username appears in URL paths ({@code /user/{username}},
 * {@code /admin/users/{username}}), as the access token subject and as a fallback author name, so
 * it is limited to characters that survive a URL path segment unchanged:
 *
 * <ul>
 *   <li>{@value #MIN_LENGTH} to {@value #MAX_LENGTH} characters;
 *   <li>ASCII letters, digits, {@code _}, {@code -} and {@code .} only;
 *   <li>starts with a letter or digit;
 *   <li>no two consecutive dots, and does not end with a dot;
 *   <li>not one of the {@link #RESERVED reserved names}, compared ignoring case.
 * </ul>
 *
 * <p>Usernames are unique ignoring case; the stored value keeps the case it was created with. The
 * rule applies when an account is created. Accounts created before it keep working.
 */
public final class UsernamePolicy {

    public static final int MIN_LENGTH = 3;
    public static final int MAX_LENGTH = 32;

    /** The format part of the rule, for clients that mirror it. Length and dots are included. */
    public static final String PATTERN =
            "^(?=.{"
                    + MIN_LENGTH
                    + ","
                    + MAX_LENGTH
                    + "}$)(?!.*\\.\\.)[A-Za-z0-9][A-Za-z0-9_.-]*(?<!\\.)$";

    /** Route segments and keywords that would be ambiguous as a username, in lower case. */
    public static final Set<String> RESERVED =
            Set.of(
                    "me",
                    "api",
                    "user",
                    "users",
                    "public",
                    "oauth2",
                    "login",
                    "logout",
                    "null",
                    "undefined");

    public static final String INVALID_MESSAGE =
            "username must be "
                    + MIN_LENGTH
                    + " to "
                    + MAX_LENGTH
                    + " characters of ASCII letters, digits, '_', '-' or '.', start with a letter"
                    + " or digit, and not contain '..' or end with '.'.";

    public static final String NOT_AVAILABLE_MESSAGE = "This username is not available.";

    private static final Pattern USERNAME = Pattern.compile(PATTERN);

    private UsernamePolicy() {
        // Utility class.
    }

    /**
     * Returns {@code username} unchanged when it meets the rule. The value is not trimmed: a name
     * with surrounding whitespace is refused rather than silently changed.
     *
     * @throws BadRequestException with {@code "username is required."} when missing or blank, with
     *     {@link #INVALID_MESSAGE} when the format is wrong, or with {@link #NOT_AVAILABLE_MESSAGE}
     *     when the name is reserved
     */
    public static String validate(final String username) {
        if (username == null || username.isBlank()) {
            throw new BadRequestException("username is required.");
        }
        if (isReserved(username)) {
            throw new BadRequestException(NOT_AVAILABLE_MESSAGE);
        }
        if (!USERNAME.matcher(username).matches()) {
            throw new BadRequestException(INVALID_MESSAGE);
        }
        return username;
    }

    /** Whether {@code username} meets the whole rule. */
    public static boolean isValid(final String username) {
        return username != null && USERNAME.matcher(username).matches() && !isReserved(username);
    }

    /** Whether {@code username} is a reserved name, ignoring case. */
    public static boolean isReserved(final String username) {
        return username != null && RESERVED.contains(username.toLowerCase(Locale.ROOT));
    }
}

package com.akbo.auth.util;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import com.akbo.auth.exception.BadRequestException;
import org.junit.jupiter.api.Test;

import java.util.List;

class UsernamePolicyTest {

    @Test
    void acceptsLettersDigitsUnderscoreHyphenAndSingleDots() {
        for (String username :
                List.of(
                        "abc",
                        "Alice",
                        "9lives",
                        "jane.doe",
                        "j.r.r.tolkien",
                        "ink_writer",
                        "ink-writer",
                        "a__b",
                        "a--b",
                        "admin",
                        "a".repeat(32))) {
            assertEquals(username, UsernamePolicy.validate(username), username);
            assertTrue(UsernamePolicy.isValid(username), username);
        }
    }

    @Test
    void refusesLengthOutsideThreeToThirtyTwo() {
        assertInvalid("ab");
        assertInvalid("a");
        assertInvalid("a".repeat(33));
    }

    @Test
    void refusesMissingOrBlankWithRequiredMessage() {
        for (String username : new String[] {null, "", "   "}) {
            BadRequestException error =
                    assertThrows(
                            BadRequestException.class, () -> UsernamePolicy.validate(username));
            assertEquals("username is required.", error.getStatusText());
            assertFalse(UsernamePolicy.isValid(username));
        }
    }

    @Test
    void refusesCharactersThatBreakUrlPathsOrLookAlike() {
        for (String username :
                List.of(
                        "bad/name",
                        "bad\\name",
                        "bad%2Fname",
                        "bad;name",
                        "bad name",
                        " padded",
                        "padded ",
                        "bad?name",
                        "bad#name",
                        "bad@example.com",
                        "bad+name",
                        "bad:name",
                        "bad\tname",
                        "bad\nname",
                        "name\n",
                        "b\u00e4d",
                        "\u0430dmin",
                        "bad\u200Bname")) {
            assertInvalid(username);
        }
    }

    @Test
    void mustStartWithLetterOrDigit() {
        assertInvalid(".abc");
        assertInvalid("_abc");
        assertInvalid("-abc");
    }

    @Test
    void refusesDotSegmentsConsecutiveDotsAndTrailingDot() {
        assertInvalid("...");
        assertInvalid("a..b");
        assertInvalid("abc.");
        assertInvalid("ab.c.");
    }

    @Test
    void refusesReservedNamesIgnoringCase() {
        for (String username :
                List.of(
                        "me",
                        "ME",
                        "api",
                        "user",
                        "Users",
                        "public",
                        "oauth2",
                        "LOGIN",
                        "logout",
                        "null",
                        "undefined")) {
            assertTrue(UsernamePolicy.isReserved(username), username);
            assertFalse(UsernamePolicy.isValid(username), username);
            BadRequestException error =
                    assertThrows(
                            BadRequestException.class,
                            () -> UsernamePolicy.validate(username),
                            username);
            assertEquals(UsernamePolicy.NOT_AVAILABLE_MESSAGE, error.getStatusText(), username);
        }
        assertFalse(UsernamePolicy.isReserved("admin"));
        assertFalse(UsernamePolicy.isReserved("users1"));
    }

    private static void assertInvalid(final String username) {
        BadRequestException error =
                assertThrows(
                        BadRequestException.class,
                        () -> UsernamePolicy.validate(username),
                        username);
        assertEquals(UsernamePolicy.INVALID_MESSAGE, error.getStatusText(), username);
        assertFalse(UsernamePolicy.isValid(username), username);
    }
}

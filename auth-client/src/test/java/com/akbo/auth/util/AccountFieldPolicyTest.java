package com.akbo.auth.util;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import com.akbo.auth.exception.BadRequestException;
import org.junit.jupiter.api.Test;

class AccountFieldPolicyTest {

    @Test
    void displayName_isTrimmedAndBlankMeansUnset() {
        assertEquals("Pen Name", AccountFieldPolicy.displayName("  Pen Name \t"));
        assertNull(AccountFieldPolicy.displayName(null));
        assertNull(AccountFieldPolicy.displayName("   "));
    }

    @Test
    void displayName_countsCharactersNotUtf16Units() {
        // 50 emoji are 100 UTF-16 units but 50 characters
        assertEquals(
                50,
                AccountFieldPolicy.displayName("\uD83D\uDCDA".repeat(50)).codePointCount(0, 100));
        assertThrows(
                BadRequestException.class,
                () -> AccountFieldPolicy.displayName("\uD83D\uDCDA".repeat(51)));
        assertThrows(
                BadRequestException.class, () -> AccountFieldPolicy.displayName("a".repeat(51)));
    }

    @Test
    void displayName_rejectsControlCharactersAndLineSeparators() {
        assertThrows(BadRequestException.class, () -> AccountFieldPolicy.displayName("a\u0000b"));
        assertThrows(BadRequestException.class, () -> AccountFieldPolicy.displayName("a\nb"));
        assertThrows(BadRequestException.class, () -> AccountFieldPolicy.displayName("a\u2028b"));
    }

    @Test
    void displayName_rejectsBidiOverridesAndInvisibleCharacters() {
        assertThrows(
                BadRequestException.class,
                () -> AccountFieldPolicy.displayName("admin\u202Egnp.exe\u200B"));
        assertThrows(BadRequestException.class, () -> AccountFieldPolicy.displayName("a\u202Eb"));
        assertThrows(BadRequestException.class, () -> AccountFieldPolicy.displayName("a\u2066b"));
        assertThrows(BadRequestException.class, () -> AccountFieldPolicy.displayName("a\u200Bb"));
        assertThrows(BadRequestException.class, () -> AccountFieldPolicy.displayName("a\uFEFFb"));
        assertThrows(BadRequestException.class, () -> AccountFieldPolicy.displayName("a\u200Fb"));
        assertThrows(BadRequestException.class, () -> AccountFieldPolicy.displayName("a\uD800b"));
        // A joiner that joins nothing visible is refused
        assertThrows(BadRequestException.class, () -> AccountFieldPolicy.displayName("\u200Dab"));
        assertThrows(BadRequestException.class, () -> AccountFieldPolicy.displayName("ab\u200D"));
        assertThrows(
                BadRequestException.class, () -> AccountFieldPolicy.displayName("a\u200D\u200Bb"));
    }

    @Test
    void displayName_keepsEmojiZwjSequences() {
        // Woman technologist: U+1F469 U+200D U+1F4BB; rainbow flag with a variation selector
        String technologist = "\uD83D\uDC69\u200D\uD83D\uDCBB";
        String rainbowFlag = "\uD83C\uDFF3\uFE0F\u200D\uD83C\uDF08";
        assertEquals(
                "Ink " + technologist + rainbowFlag,
                AccountFieldPolicy.displayName("Ink " + technologist + rainbowFlag));
    }

    @Test
    void personName_allowsUpToOneHundredCharacters() {
        assertEquals("x".repeat(100), AccountFieldPolicy.personName("firstName", "x".repeat(100)));
        assertThrows(
                BadRequestException.class,
                () -> AccountFieldPolicy.personName("firstName", "x".repeat(101)));
    }

    @Test
    void emailAddress_isRequiredAndTrimmed() {
        assertEquals("ada@example.com", AccountFieldPolicy.emailAddress(" ada@example.com "));
        assertThrows(BadRequestException.class, () -> AccountFieldPolicy.emailAddress(null));
        assertThrows(BadRequestException.class, () -> AccountFieldPolicy.emailAddress(" "));
        assertThrows(
                BadRequestException.class, () -> AccountFieldPolicy.emailAddress("no-at-sign"));
        assertThrows(BadRequestException.class, () -> AccountFieldPolicy.emailAddress("a@b@c"));
        assertThrows(BadRequestException.class, () -> AccountFieldPolicy.emailAddress("a b@c.d"));
    }
}

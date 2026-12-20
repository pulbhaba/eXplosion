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
    void displayName_keepsSinhalaJoinersBetweenVisibleCharacters() {
        // "ශ්‍රී": sha, al-lakuna, ZWJ, ra, ii (rakaransaya)
        String sri = "\u0DC1\u0DCA\u200D\u0DBB\u0DD3";
        // "ක්‌ෂ": ka, al-lakuna, ZWNJ, ssa (keeps the letters from joining)
        String ksha = "\u0D9A\u0DCA\u200C\u0DC2";
        assertEquals(sri, AccountFieldPolicy.displayName(sri));
        assertEquals(ksha, AccountFieldPolicy.displayName(ksha));
        assertEquals(
                sri + " " + ksha, AccountFieldPolicy.displayName(" " + sri + " " + ksha + " "));
        assertEquals("a\u200Cb", AccountFieldPolicy.displayName("a\u200Cb"));
    }

    @Test
    void displayName_rejectsJoinersThatJoinNothingVisible() {
        for (String joiner : new String[] {"\u200D", "\u200C"}) {
            assertThrows(
                    BadRequestException.class, () -> AccountFieldPolicy.displayName(joiner + "ab"));
            assertThrows(
                    BadRequestException.class, () -> AccountFieldPolicy.displayName("ab" + joiner));
            assertThrows(BadRequestException.class, () -> AccountFieldPolicy.displayName(joiner));
            assertThrows(
                    BadRequestException.class,
                    () -> AccountFieldPolicy.displayName("a" + joiner + joiner + "b"));
            assertThrows(
                    BadRequestException.class,
                    () -> AccountFieldPolicy.displayName("a " + joiner + "b"));
            assertThrows(
                    BadRequestException.class,
                    () -> AccountFieldPolicy.displayName("a" + joiner + " b"));
            assertThrows(
                    BadRequestException.class,
                    () -> AccountFieldPolicy.displayName("a" + joiner + "\u202Eb"));
            assertThrows(
                    BadRequestException.class,
                    () -> AccountFieldPolicy.displayName("a\u200B" + joiner + "b"));
        }
        assertThrows(
                BadRequestException.class, () -> AccountFieldPolicy.displayName("a\u200D\u200Cb"));
        assertThrows(
                BadRequestException.class,
                () -> AccountFieldPolicy.displayName("\u0DC1\u0DCA\u200D\u202E\u0DBB"));
    }

    @Test
    void displayName_keepsJoinersAfterAVirama() {
        // Malayalam old-style chillu: virama and ZWJ at the end of a word, then a space
        String malayalam = "\u0D05\u0D35\u0D28\u0D4D\u200D \u0D2A\u0D4B\u0D2F\u0D3F";
        assertEquals(malayalam, AccountFieldPolicy.displayName(malayalam));
        // Kannada: virama and ZWJ at the very end
        assertEquals("\u0C95\u0CCD\u200D", AccountFieldPolicy.displayName("\u0C95\u0CCD\u200D"));
        // Devanagari: ZWNJ and ZWJ pair after a virama
        assertEquals(
                "\u0915\u094D\u200C\u200D\u0937",
                AccountFieldPolicy.displayName("\u0915\u094D\u200C\u200D\u0937"));
        // Sinhala: virama followed by a joiner and a space
        assertEquals(
                "\u0D9A\u0DCA\u200C x", AccountFieldPolicy.displayName("\u0D9A\u0DCA\u200C x"));
    }

    @Test
    void displayName_rejectsJoinersAfterAViramaThatAreNotAllowed() {
        // A joiner can never be first, and the virama exception does not chain past one pair
        assertThrows(
                BadRequestException.class, () -> AccountFieldPolicy.displayName("\u200D\u0915"));
        assertThrows(
                BadRequestException.class,
                () -> AccountFieldPolicy.displayName("\u0915\u094D\u200D\u200C\u0937"));
        assertThrows(
                BadRequestException.class,
                () -> AccountFieldPolicy.displayName("\u0915\u094D\u200C\u200C\u0937"));
        assertThrows(
                BadRequestException.class,
                () -> AccountFieldPolicy.displayName("\u0915\u094D\u200C\u200D\u200D\u0937"));
    }

    @Test
    void displayName_doesNotTreatInvisibleFillersAsVisibleNeighbours() {
        for (String filler :
                new String[] {
                    "\u3164", "\u115F", "\u1160", "\uFFA0", "\u2800", "\u034F", "\uFE0F"
                }) {
            assertThrows(
                    BadRequestException.class,
                    () -> AccountFieldPolicy.displayName("a\u200D" + filler + "b"));
            assertThrows(
                    BadRequestException.class,
                    () -> AccountFieldPolicy.displayName(filler + "\u200Cb"));
        }
        // A variation selector after another one is standalone
        assertThrows(
                BadRequestException.class,
                () -> AccountFieldPolicy.displayName("a\uFE0F\uFE0F\u200Db"));
        // The fillers themselves are still allowed without a joiner
        assertEquals("a\u3164b", AccountFieldPolicy.displayName("a\u3164b"));
    }

    @Test
    void displayName_rejectsPrivateUseCodePoints() {
        assertThrows(BadRequestException.class, () -> AccountFieldPolicy.displayName("a\uE000b"));
        assertThrows(
                BadRequestException.class,
                () -> AccountFieldPolicy.displayName("a\uDB80\uDC00b")); // U+F0000
    }

    @Test
    void displayName_acceptsCharactersNewerThanTheJvmUnicodeData() {
        // U+1FAE0 MELTING FACE (Unicode 14) is unassigned in Java 17's Unicode 13 data
        String meltingFace = "\uD83E\uDEE0";
        assertEquals("Ink " + meltingFace, AccountFieldPolicy.displayName("Ink " + meltingFace));
        // U+1FAF1 U+1F3FB U+200D U+1FAF2 U+1F3FF: handshake with skin tones (Unicode 14)
        String handshake = "\uD83E\uDEF1\uD83C\uDFFB\u200D\uD83E\uDEF2\uD83C\uDFFF";
        assertEquals(handshake, AccountFieldPolicy.displayName(handshake));
        // ZWJ between a person and a Unicode 14 emoji
        String sequence = "\uD83D\uDC69\u200D\uD83E\uDEE0";
        assertEquals(sequence, AccountFieldPolicy.displayName(sequence));
    }

    @Test
    void displayName_rejectsAJoinerNextToASpace() {
        // Accepted before the joiner rule was tightened; such stored values now fail on save
        assertThrows(
                BadRequestException.class, () -> AccountFieldPolicy.displayName("Ink \u200D Pen"));
        assertThrows(
                BadRequestException.class, () -> AccountFieldPolicy.displayName("Ink\u200D Pen"));
        assertThrows(
                BadRequestException.class, () -> AccountFieldPolicy.displayName("Ink \u200CPen"));
    }

    @Test
    void personName_usesTheSameJoinerRule() {
        assertEquals("a\u200Cb", AccountFieldPolicy.personName("lastName", "a\u200Cb"));
        assertThrows(
                BadRequestException.class,
                () -> AccountFieldPolicy.personName("lastName", "a\u200C b"));
        assertThrows(
                BadRequestException.class,
                () -> AccountFieldPolicy.personName("lastName", "a\u202Eb"));
    }

    @Test
    void personName_allowsUpToOneHundredCharacters() {
        assertEquals("x".repeat(100), AccountFieldPolicy.personName("firstName", "x".repeat(100)));
        assertThrows(
                BadRequestException.class,
                () -> AccountFieldPolicy.personName("firstName", "x".repeat(101)));
    }

    @Test
    void emailAddress_refusesEveryHiddenCharacterIncludingJoiners() {
        assertThrows(
                BadRequestException.class,
                () -> AccountFieldPolicy.emailAddress("ab\u200Ccd@example.com"));
        assertThrows(
                BadRequestException.class,
                () -> AccountFieldPolicy.emailAddress("ab\u200Dcd@example.com"));
        assertThrows(
                BadRequestException.class,
                () -> AccountFieldPolicy.emailAddress("\u0915\u094D\u200D@example.com"));
        assertThrows(
                BadRequestException.class,
                () -> AccountFieldPolicy.emailAddress("\u0915\u094D\u200C@example.com"));
        assertThrows(
                BadRequestException.class,
                () -> AccountFieldPolicy.emailAddress("ab\u202Ecd@example.com"));
        assertThrows(
                BadRequestException.class,
                () -> AccountFieldPolicy.emailAddress("ab\uE000cd@example.com"));
        assertEquals(
                "\u0915\u094D\u0937@example.com",
                AccountFieldPolicy.emailAddress("\u0915\u094D\u0937@example.com"));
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

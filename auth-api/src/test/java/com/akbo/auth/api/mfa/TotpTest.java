package com.akbo.auth.api.mfa;

import static org.assertj.core.api.Assertions.assertThat;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.charset.StandardCharsets;
import java.time.Instant;

class TotpTest {

    private static final byte[] RFC_KEY =
            "12345678901234567890".getBytes(StandardCharsets.US_ASCII);

    /** RFC 6238 appendix B, SHA1 vectors. */
    @ParameterizedTest
    @CsvSource({
        "59,94287082",
        "1111111109,07081804",
        "1111111111,14050471",
        "1234567890,89005924",
        "2000000000,69279037",
        "20000000000,65353130"
    })
    void generate_matchesRfc6238Vectors(final long seconds, final String expected) {
        long step = Totp.step(Instant.ofEpochSecond(seconds));

        assertThat(Totp.generate(RFC_KEY, step, 8)).isEqualTo(expected);
        assertThat(Totp.generate(RFC_KEY, step, Totp.DIGITS)).isEqualTo(expected.substring(2));
    }

    @Test
    void match_acceptsOneStepEitherSide() {
        long current = 1_000;

        for (long step = current - 1; step <= current + 1; step++) {
            String code = Totp.generate(RFC_KEY, step, Totp.DIGITS);
            assertThat(Totp.match(RFC_KEY, code, current, null)).hasValue(step);
        }
    }

    @Test
    void match_rejectsCodesOutsideTheWindow() {
        long current = 1_000;

        assertThat(Totp.match(RFC_KEY, Totp.generate(RFC_KEY, current - 2, 6), current, null))
                .isEmpty();
        assertThat(Totp.match(RFC_KEY, Totp.generate(RFC_KEY, current + 2, 6), current, null))
                .isEmpty();
    }

    @Test
    void match_rejectsStepsAtOrBeforeTheLastUsedStep() {
        long current = 1_000;
        String code = Totp.generate(RFC_KEY, current, Totp.DIGITS);

        assertThat(Totp.match(RFC_KEY, code, current, current)).isEmpty();
        assertThat(Totp.match(RFC_KEY, code, current, current + 1)).isEmpty();
        assertThat(Totp.match(RFC_KEY, code, current, current - 1)).hasValue(current);
    }

    @Test
    void match_rejectsWrongAndMissingCodes() {
        assertThat(Totp.match(RFC_KEY, null, 1_000, null)).isEmpty();
        String code = Totp.generate(RFC_KEY, 1_000, Totp.DIGITS);
        String wrong = code.equals("000000") ? "111111" : "000000";
        assertThat(Totp.match(RFC_KEY, wrong, 1_000, null)).isEmpty();
    }

    @Test
    void normalise_stripsSpaces() {
        assertThat(Totp.normalise(" 123 456 ")).isEqualTo("123456");
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "12345", "1234567", "12345a", "12-456"})
    void normalise_rejectsAnythingButSixDigits(final String code) {
        assertThat(Totp.normalise(code)).isNull();
    }
}

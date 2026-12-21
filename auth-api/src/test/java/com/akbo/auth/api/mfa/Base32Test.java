package com.akbo.auth.api.mfa;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;

class Base32Test {

    /** RFC 4648 section 10 test vectors, without padding. */
    @ParameterizedTest
    @CsvSource({
        "'',''",
        "f,MY",
        "fo,MZXQ",
        "foo,MZXW6",
        "foob,MZXW6YQ",
        "fooba,MZXW6YTB",
        "foobar,MZXW6YTBOI"
    })
    void encodeAndDecode_matchRfc4648Vectors(final String plain, final String encoded) {
        byte[] bytes = plain.getBytes(StandardCharsets.US_ASCII);

        assertThat(Base32.encode(bytes)).isEqualTo(encoded);
        assertThat(Base32.decode(encoded)).isEqualTo(bytes);
    }

    @Test
    void decode_ignoresCaseAndPadding() {
        assertThat(Base32.decode("mzxw6ytboi======"))
                .isEqualTo("foobar".getBytes(StandardCharsets.US_ASCII));
    }

    @Test
    void roundTrip_randomData() {
        SecureRandom random = new SecureRandom();
        for (int length = 0; length < 64; length++) {
            byte[] data = new byte[length];
            random.nextBytes(data);
            assertThat(Base32.decode(Base32.encode(data))).isEqualTo(data);
        }
    }

    @Test
    void rejectsInputAboveTheLengthLimit() {
        byte[] largest = new byte[Base32.MAX_BYTES];
        String encoded = Base32.encode(largest);

        assertThat(Base32.decode(encoded)).isEqualTo(largest);
        assertThatThrownBy(() -> Base32.encode(new byte[Base32.MAX_BYTES + 1]))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Base32.decode("A".repeat(Base32.MAX_CHARACTERS + 1)))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void decode_rejectsCharactersOutsideTheAlphabet() {
        assertThatThrownBy(() -> Base32.decode("MZ1W"))
                .isInstanceOf(IllegalArgumentException.class);
    }
}

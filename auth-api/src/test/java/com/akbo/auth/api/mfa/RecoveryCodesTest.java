package com.akbo.auth.api.mfa;

import static org.assertj.core.api.Assertions.assertThat;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.security.SecureRandom;
import java.util.List;

class RecoveryCodesTest {

    @Test
    void generate_returnsTenDistinctFormattedCodes() {
        List<String> codes = RecoveryCodes.generate(new SecureRandom());

        assertThat(codes).hasSize(10).doesNotHaveDuplicates();
        assertThat(codes).allMatch(code -> code.matches("[a-z2-7]{5}-[a-z2-7]{5}"));
    }

    @Test
    void normalise_ignoresCaseSpacesAndHyphens() {
        assertThat(RecoveryCodes.normalise(" ABCDE - fgh23 ")).isEqualTo("abcdefgh23");
        assertThat(RecoveryCodes.normalise("abcde-fgh23")).isEqualTo("abcdefgh23");
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "abcde-fgh2", "abcde-fgh234", "abcde-fgh18", "123456"})
    void normalise_rejectsValuesThatCannotBeRecoveryCodes(final String code) {
        assertThat(RecoveryCodes.normalise(code)).isNull();
    }

    @Test
    void hash_isSha256Hex() {
        assertThat(RecoveryCodes.hash("abcdefgh23"))
                .hasSize(64)
                .matches("[0-9a-f]{64}")
                .isEqualTo(RecoveryCodes.hash("abcdefgh23"))
                .isNotEqualTo(RecoveryCodes.hash("abcdefgh22"));
    }
}

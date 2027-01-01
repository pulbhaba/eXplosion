package com.akbo.auth.api.security;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class DirectVisitFilterTest {

    @ParameterizedTest
    @ValueSource(strings = {"https://app.example.com/auth/login", " http://localhost:3002/login "})
    void acceptsAWebAddress(final String address) {
        assertThatCode(() -> new DirectVisitFilter(address)).doesNotThrowAnyException();
    }

    @ParameterizedTest
    @ValueSource(strings = {"/auth/login", "app.example.com", "javascript:alert(1)", "https://a b"})
    void refusesAnythingElse(final String address) {
        assertThatThrownBy(() -> new DirectVisitFilter(address))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("app.auth.application-sign-in-url");
    }
}

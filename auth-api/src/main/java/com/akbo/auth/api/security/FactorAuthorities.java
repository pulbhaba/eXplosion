package com.akbo.auth.api.security;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.FactorGrantedAuthority;

/**
 * Spring Security marks a sign-in with {@code FACTOR_*} authorities. eXplosion has its own second
 * step and reads authorities as roles, so it removes them: otherwise they would appear in the
 * {@code roles} claim, in login sessions and in stored authorizations.
 */
public final class FactorAuthorities {

    private FactorAuthorities() {}

    public static Authentication remove(final Authentication authentication) {
        if (authentication == null
                || authentication.getAuthorities().stream()
                        .noneMatch(FactorGrantedAuthority.class::isInstance)) {
            return authentication;
        }
        return authentication.toBuilder()
                .authorities(
                        authorities ->
                                authorities.removeIf(FactorGrantedAuthority.class::isInstance))
                .build();
    }
}

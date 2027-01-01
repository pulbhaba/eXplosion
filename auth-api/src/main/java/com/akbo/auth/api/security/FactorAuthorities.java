package com.akbo.auth.api.security;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.FactorGrantedAuthority;

import java.util.Collection;
import java.util.List;

/**
 * Spring Security marks a sign-in with {@code FACTOR_*} authorities. eXplosion has its own second
 * step and reads authorities as roles, so it removes them: otherwise they would appear in the
 * {@code roles} claim, in login sessions and in stored authorizations.
 */
public final class FactorAuthorities {

    private FactorAuthorities() {}

    public static List<GrantedAuthority> without(
            final Collection<? extends GrantedAuthority> authorities) {
        return authorities.stream()
                .filter(authority -> !(authority instanceof FactorGrantedAuthority))
                .<GrantedAuthority>map(authority -> authority)
                .toList();
    }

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

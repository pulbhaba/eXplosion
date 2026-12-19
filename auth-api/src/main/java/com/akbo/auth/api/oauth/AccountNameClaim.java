package com.akbo.auth.api.oauth;

import com.akbo.auth.dao.entity.User;

/**
 * The {@code name} claim of a user access token: the account's display name when it has one,
 * otherwise its username. Resource servers show it as the account's public name (for example a
 * novel's author) without calling back to this service.
 */
public final class AccountNameClaim {

    public static final String CLAIM = "name";

    private AccountNameClaim() {
        // Utility class.
    }

    /**
     * Resolves the claim value for an account loaded from the database. {@code principal} is the
     * loaded account; when it is not an {@link User} entity, {@code username} is used.
     */
    public static String of(final Object principal, final String username) {
        if (principal instanceof User account
                && account.getDisplayName() != null
                && !account.getDisplayName().isBlank()) {
            return account.getDisplayName();
        }
        return username;
    }
}

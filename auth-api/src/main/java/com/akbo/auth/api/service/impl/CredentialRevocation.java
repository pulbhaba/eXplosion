package com.akbo.auth.api.service.impl;

import com.akbo.auth.api.metrics.AuthenticationMetrics;
import com.akbo.auth.api.metrics.AuthenticationMetrics.RevocationSource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.AuthenticatedPrincipal;
import org.springframework.security.core.session.SessionInformation;
import org.springframework.security.core.session.SessionRegistry;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.function.Supplier;

/**
 * Replaces an account's credentials and revokes everything issued under the old ones. Shared by the
 * self-service password change and the reset-token flow so both revoke the same way.
 */
@Component
public class CredentialRevocation {

    /** Every stored authorization of the account: password, authorization-code and refresh. */
    static final String DELETE_AUTHORIZATIONS_SQL =
            "DELETE FROM oauth2_authorization WHERE principal_name = ?";

    private final JdbcTemplate jdbcTemplate;
    private final TransactionTemplate transactionTemplate;
    private final SessionRegistry sessionRegistry;
    private final AuthenticationMetrics metrics;

    public CredentialRevocation(
            final JdbcTemplate jdbcTemplate,
            final PlatformTransactionManager transactionManager,
            final SessionRegistry sessionRegistry,
            final AuthenticationMetrics metrics) {
        this.jdbcTemplate = jdbcTemplate;
        this.transactionTemplate = new TransactionTemplate(transactionManager);
        this.sessionRegistry = sessionRegistry;
        this.metrics = metrics;
    }

    /** What a credential change revoked. */
    public record Result(int revokedAuthorizations, int expiredSessions) {}

    /**
     * Runs {@code change} (which saves the new password) in one transaction with the deletion of
     * every stored OAuth2 authorization of {@code username}, so the password and the revocation
     * commit or roll back together. An exception from {@code change} rolls back both and is
     * rethrown.
     *
     * <p>Login sessions live in memory, outside the transaction. They are expired before the
     * change, so no live session can authorise a new code while it runs, and again after it for any
     * session that signed in with the old password in the meantime. Access tokens already issued
     * stay valid until they expire.
     */
    public Result replaceCredentials(final String username, final Runnable change) {
        int expired = expireLoginSessions(username);
        final Integer revoked =
                transactionTemplate.execute(
                        status -> {
                            change.run();
                            return jdbcTemplate.update(DELETE_AUTHORIZATIONS_SQL, username);
                        });
        expired += expireLoginSessions(username);
        final int revokedCount = revoked == null ? 0 : revoked;
        metrics.tokensRevoked(RevocationSource.CREDENTIAL_CHANGE, revokedCount);
        return new Result(revokedCount, expired);
    }

    /** What {@link #changeThenRevoke} returned and revoked. */
    public record Outcome<T>(T value, Result result) {}

    /**
     * Runs {@code change} in one transaction with the deletion of every stored OAuth2 authorization
     * of {@code username}, then expires the account's login sessions once that has committed. An
     * exception from {@code change} or from the deletion rolls back both and is rethrown; nothing
     * is revoked then. Unlike {@link #replaceCredentials}, sessions are not expired before the
     * change, so a change that is refused (such as a wrong MFA code) leaves them alone.
     */
    public <T> Outcome<T> changeThenRevoke(final String username, final Supplier<T> change) {
        final Object[] value = new Object[1];
        final Integer revoked =
                transactionTemplate.execute(
                        status -> {
                            value[0] = change.get();
                            return jdbcTemplate.update(DELETE_AUTHORIZATIONS_SQL, username);
                        });
        final int expired = expireLoginSessions(username);
        final int revokedCount = revoked == null ? 0 : revoked;
        metrics.tokensRevoked(RevocationSource.CREDENTIAL_CHANGE, revokedCount);
        @SuppressWarnings("unchecked")
        final T result = (T) value[0];
        return new Outcome<>(result, new Result(revokedCount, expired));
    }

    /**
     * Expires every hosted-login session (form or social login) of the account. The next request on
     * such a session is logged out and sent to the login page, so it can no longer complete the
     * authorization-code flow without the new password.
     */
    private int expireLoginSessions(final String username) {
        int expired = 0;
        for (Object principal : sessionRegistry.getAllPrincipals()) {
            if (!username.equals(principalName(principal))) {
                continue;
            }
            for (SessionInformation session : sessionRegistry.getAllSessions(principal, false)) {
                session.expireNow();
                expired++;
            }
        }
        return expired;
    }

    private static String principalName(final Object principal) {
        if (principal instanceof UserDetails userDetails) {
            return userDetails.getUsername();
        }
        if (principal instanceof AuthenticatedPrincipal authenticated) {
            return authenticated.getName();
        }
        if (principal instanceof java.security.Principal named) {
            return named.getName();
        }
        return String.valueOf(principal);
    }
}

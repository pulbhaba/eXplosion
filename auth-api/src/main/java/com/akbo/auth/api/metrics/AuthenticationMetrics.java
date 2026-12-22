package com.akbo.auth.api.metrics;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.stereotype.Component;

import java.util.Set;

/**
 * Counters for sign-ins, second-step codes, token issuance and revocation. Tags carry only values
 * from small fixed sets and registered client ids: never a username, token, code or secret.
 */
@Component
public class AuthenticationMetrics {

    /** Sign-in attempts, tagged {@value #RESULT} ({@link LoginResult}). */
    public static final String LOGINS = "auth.logins";

    /** Second-step (TOTP or recovery) code checks, tagged {@value #RESULT} (success, failure). */
    public static final String MFA_VERIFICATIONS = "auth.mfa.verifications";

    /**
     * Access tokens issued by the token endpoint, tagged {@value #GRANT_TYPE} and {@value
     * #CLIENT_ID}.
     */
    public static final String TOKENS_ISSUED = "auth.tokens.issued";

    /** Revoked tokens and authorizations, tagged {@value #SOURCE} ({@link RevocationSource}). */
    public static final String TOKENS_REVOKED = "auth.tokens.revoked";

    public static final String RESULT = "result";
    public static final String GRANT_TYPE = "grant_type";
    public static final String CLIENT_ID = "client_id";
    public static final String SOURCE = "source";

    /**
     * Grant type tag of a request whose grant type is missing or not one of {@link #GRANT_TYPES}.
     */
    public static final String OTHER = "other";

    private static final Set<String> GRANT_TYPES =
            Set.of(
                    AuthorizationGrantType.AUTHORIZATION_CODE.getValue(),
                    AuthorizationGrantType.REFRESH_TOKEN.getValue(),
                    AuthorizationGrantType.CLIENT_CREDENTIALS.getValue(),
                    "password",
                    AuthorizationGrantType.DEVICE_CODE.getValue(),
                    AuthorizationGrantType.TOKEN_EXCHANGE.getValue(),
                    AuthorizationGrantType.JWT_BEARER.getValue());

    /** Outcome of a sign-in attempt. */
    public enum LoginResult {
        SUCCESS,
        FAILURE,
        LOCKED;

        String tag() {
            return name().toLowerCase();
        }
    }

    /** Where a revocation came from. */
    public enum RevocationSource {
        /** The OAuth 2.0 revocation endpoint ({@code /oauth2/revoke}); one per accepted request. */
        REVOCATION_ENDPOINT,
        /** {@code POST /user/logout}: the access token and the refresh token's authorization. */
        LOGOUT,
        /** A password, MFA or account change that revoked every authorization of the account. */
        CREDENTIAL_CHANGE;

        String tag() {
            return name().toLowerCase();
        }
    }

    private final MeterRegistry registry;

    /** Registers the counters with fixed tags at zero, so they are scraped before any event. */
    public AuthenticationMetrics(final MeterRegistry registry) {
        this.registry = registry;
        for (LoginResult result : LoginResult.values()) {
            loginCounter(result);
        }
        mfaCounter(true);
        mfaCounter(false);
        for (RevocationSource source : RevocationSource.values()) {
            revokedCounter(source);
        }
    }

    public void login(final LoginResult result) {
        loginCounter(result).increment();
    }

    public void mfaVerification(final boolean success) {
        mfaCounter(success).increment();
    }

    /**
     * Counts an issued access token. A grant type outside the known set is tagged {@value #OTHER},
     * so a caller cannot add tag values; the client id is that of a registered client.
     */
    public void tokenIssued(final String grantType, final String clientId) {
        Counter.builder(TOKENS_ISSUED)
                .description("Access tokens issued by grant type and client")
                .tag(
                        GRANT_TYPE,
                        grantType != null && GRANT_TYPES.contains(grantType) ? grantType : OTHER)
                .tag(CLIENT_ID, clientId)
                .register(registry)
                .increment();
    }

    public void tokensRevoked(final RevocationSource source, final int count) {
        if (count <= 0) {
            return;
        }
        revokedCounter(source).increment(count);
    }

    private Counter loginCounter(final LoginResult result) {
        return Counter.builder(LOGINS)
                .description("Sign-in attempts by result")
                .tag(RESULT, result.tag())
                .register(registry);
    }

    private Counter mfaCounter(final boolean success) {
        return Counter.builder(MFA_VERIFICATIONS)
                .description("Second-step code checks by result")
                .tag(RESULT, success ? "success" : "failure")
                .register(registry);
    }

    private Counter revokedCounter(final RevocationSource source) {
        return Counter.builder(TOKENS_REVOKED)
                .description("Revoked access tokens and authorizations by source")
                .tag(SOURCE, source.tag())
                .register(registry);
    }
}

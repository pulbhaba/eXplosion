package com.akbo.auth.api.oauth.password;

import org.springframework.lang.Nullable;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationGrantAuthenticationToken;

import java.util.Map;

/** Authentication token representing the Resource Owner Password Credentials grant request. */
public class OAuth2PasswordAuthenticationToken extends OAuth2AuthorizationGrantAuthenticationToken {

    /** The framework no longer defines this grant type; the value is the same as before. */
    public static final AuthorizationGrantType PASSWORD = new AuthorizationGrantType("password");

    private final Authentication clientPrincipal;

    /**
     * The failure of this request (credentials or second step), once the provider has decided it.
     */
    private transient OAuth2AuthenticationException failure;

    public OAuth2PasswordAuthenticationToken(
            Authentication clientPrincipal, Map<String, Object> additionalParameters) {
        super(PASSWORD, clientPrincipal, additionalParameters);
        this.clientPrincipal = clientPrincipal;
    }

    @Override
    @Nullable
    public Object getCredentials() {
        return "";
    }

    @Override
    public Authentication getPrincipal() {
        return this.clientPrincipal;
    }

    @Nullable
    OAuth2AuthenticationException getFailure() {
        return failure;
    }

    void setFailure(final OAuth2AuthenticationException failure) {
        this.failure = failure;
    }
}

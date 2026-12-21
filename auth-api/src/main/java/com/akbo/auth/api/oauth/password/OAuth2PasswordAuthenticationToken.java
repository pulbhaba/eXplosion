package com.akbo.auth.api.oauth.password;

import org.springframework.lang.Nullable;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationGrantAuthenticationToken;

import java.util.Map;

/** Authentication token representing the Resource Owner Password Credentials grant request. */
public class OAuth2PasswordAuthenticationToken extends OAuth2AuthorizationGrantAuthenticationToken {

    private final Authentication clientPrincipal;

    /** The second-step failure of this request, once the provider has decided it. */
    private transient OAuth2AuthenticationException mfaFailure;

    public OAuth2PasswordAuthenticationToken(
            Authentication clientPrincipal, Map<String, Object> additionalParameters) {
        super(new AuthorizationGrantType("password"), clientPrincipal, additionalParameters);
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
    OAuth2AuthenticationException getMfaFailure() {
        return mfaFailure;
    }

    void setMfaFailure(final OAuth2AuthenticationException mfaFailure) {
        this.mfaFailure = mfaFailure;
    }
}

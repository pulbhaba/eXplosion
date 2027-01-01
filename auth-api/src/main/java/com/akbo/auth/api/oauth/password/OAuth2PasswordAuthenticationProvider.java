package com.akbo.auth.api.oauth.password;

import com.akbo.auth.api.oauth.AccountNameClaim;
import com.akbo.auth.api.oauth.ClientAudiences;
import com.akbo.auth.api.oauth.ClientSubjects;
import com.akbo.auth.api.security.FactorAuthorities;
import com.akbo.auth.api.security.mfa.MfaCodeVerifier;
import com.akbo.auth.dao.entity.User;
import com.akbo.auth.dao.repository.UserRepository;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.InternalAuthenticationServiceException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.core.*;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.*;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AccessTokenAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;

import java.security.Principal;
import java.time.Instant;
import java.util.*;
import java.util.stream.Collectors;

/**
 * AuthenticationProvider for Resource Owner Password Credentials grant (password). An account with
 * MFA also sends a TOTP or recovery code in {@value #MFA_CODE_PARAMETER}; the password is checked
 * first.
 */
public class OAuth2PasswordAuthenticationProvider implements AuthenticationProvider {

    /** Token request parameter that carries the second-step code. */
    public static final String MFA_CODE_PARAMETER = "mfa_code";

    /** Error code: the account has MFA and the request has no code. */
    public static final String MFA_REQUIRED = "mfa_required";

    /** Error code: the code is wrong; counts as a failed sign-in attempt. */
    public static final String INVALID_MFA_CODE = "invalid_mfa_code";

    private final AuthenticationManager authenticationManager;
    private final OAuth2AuthorizationService authorizationService;
    private final RegisteredClientRepository registeredClientRepository;
    private final JwtEncoder jwtEncoder;
    private final AuthorizationServerSettings authorizationServerSettings;
    private final MfaCodeVerifier mfaCodeVerifier;
    private final UserRepository userRepository;

    public OAuth2PasswordAuthenticationProvider(
            AuthenticationManager authenticationManager,
            OAuth2AuthorizationService authorizationService,
            RegisteredClientRepository registeredClientRepository,
            JwtEncoder jwtEncoder,
            AuthorizationServerSettings authorizationServerSettings,
            MfaCodeVerifier mfaCodeVerifier,
            UserRepository userRepository) {
        this.mfaCodeVerifier = mfaCodeVerifier;
        this.userRepository = userRepository;
        this.authenticationManager = authenticationManager;
        this.authorizationService = authorizationService;
        this.registeredClientRepository = registeredClientRepository;
        this.jwtEncoder = jwtEncoder;
        this.authorizationServerSettings = authorizationServerSettings;
    }

    @Override
    public Authentication authenticate(Authentication authentication)
            throws OAuth2AuthenticationException {
        if (!(authentication instanceof OAuth2PasswordAuthenticationToken passwordAuth)) {
            return null;
        }
        // The provider manager offers a failed request to its parent manager too, which holds this
        // provider as well: answer with the same error without checking or counting the password
        // or the code again, so one request is one attempt
        if (passwordAuth.getFailure() != null) {
            throw passwordAuth.getFailure();
        }
        try {
            return issueTokens(passwordAuth);
        } catch (OAuth2AuthenticationException ex) {
            passwordAuth.setFailure(ex);
            throw ex;
        }
    }

    private Authentication issueTokens(final OAuth2PasswordAuthenticationToken passwordAuth) {
        // Validate client
        Authentication clientPrincipal = getAuthenticatedClient(passwordAuth);
        RegisteredClient registeredClient = getRegisteredClient(clientPrincipal);
        if (!registeredClient
                .getAuthorizationGrantTypes()
                .contains(new AuthorizationGrantType("password"))) {
            throw new OAuth2AuthenticationException(
                    new OAuth2Error(OAuth2ErrorCodes.UNAUTHORIZED_CLIENT));
        }

        Map<String, Object> params = passwordAuth.getAdditionalParameters();
        String username = (String) params.get("username");
        String password = (String) params.get("password");
        String requestedScope = (String) params.get(OAuth2ParameterNames.SCOPE);

        if (username == null || password == null) {
            throw new OAuth2AuthenticationException(
                    new OAuth2Error(
                            OAuth2ErrorCodes.INVALID_REQUEST,
                            "Missing username or password",
                            null));
        }

        // Refuse an invalid scope before the credentials, so a request that fails anyway neither
        // counts an attempt nor uses up a code
        Set<String> authorizedScopes = resolveScopes(registeredClient, requestedScope);

        // Authenticate resource owner, then the second step
        Authentication userAuth = authenticateResourceOwner(username, password);
        verifySecondStep(userAuth, (String) params.get(MFA_CODE_PARAMETER));

        // Generate JWT access token
        Instant issuedAt = Instant.now();
        Instant expiresAt =
                issuedAt.plus(registeredClient.getTokenSettings().getAccessTokenTimeToLive());

        String scopeValue = String.join(" ", authorizedScopes);
        List<String> roles =
                userAuth.getAuthorities().stream()
                        .map(GrantedAuthority::getAuthority)
                        .sorted()
                        .toList();
        AuthorizationServerSettings as = this.authorizationServerSettings;
        String issuer = as != null ? as.getIssuer() : null;
        // The client's subject type decides sub; the username is always preferred_username
        String subject =
                ClientSubjects.subject(
                        registeredClient, userAuth.getName(), () -> accountSubject(userAuth));

        JwtClaimsSet claims =
                JwtClaimsSet.builder()
                        .issuer(issuer)
                        .subject(subject)
                        .audience(ClientAudiences.of(registeredClient))
                        .issuedAt(issuedAt)
                        .expiresAt(expiresAt)
                        .claim(OAuth2ParameterNames.SCOPE, scopeValue)
                        .claim("client_id", registeredClient.getClientId())
                        .claim("roles", roles)
                        .claim(ClientSubjects.PREFERRED_USERNAME, userAuth.getName())
                        // The principal is the account just loaded from the database
                        .claim(
                                AccountNameClaim.CLAIM,
                                AccountNameClaim.of(userAuth.getPrincipal(), userAuth.getName()))
                        .id(UUID.randomUUID().toString())
                        .build();

        JwsHeader jwsHeader = JwsHeader.with(SignatureAlgorithm.RS256).build();
        Jwt jwt = jwtEncoder.encode(JwtEncoderParameters.from(jwsHeader, claims));

        OAuth2AccessToken accessToken =
                new OAuth2AccessToken(
                        OAuth2AccessToken.TokenType.BEARER,
                        jwt.getTokenValue(),
                        issuedAt,
                        expiresAt,
                        authorizedScopes);

        // Optionally create refresh token
        OAuth2RefreshToken refreshToken = null;
        if (registeredClient
                .getAuthorizationGrantTypes()
                .contains(AuthorizationGrantType.REFRESH_TOKEN)) {
            Instant rtIssuedAt = Instant.now();
            Instant rtExpiresAt =
                    rtIssuedAt.plus(
                            registeredClient.getTokenSettings().getRefreshTokenTimeToLive());
            refreshToken =
                    new OAuth2RefreshToken(UUID.randomUUID().toString(), rtIssuedAt, rtExpiresAt);
        }

        // Build authorization
        OAuth2Authorization.Builder authorizationBuilder =
                OAuth2Authorization.withRegisteredClient(registeredClient)
                        .principalName(userAuth.getName())
                        .authorizationGrantType(OAuth2PasswordAuthenticationToken.PASSWORD)
                        .authorizedScopes(authorizedScopes)
                        // The refresh-token grant rebuilds the access token from this attribute
                        .attribute(Principal.class.getName(), toStoredPrincipal(userAuth))
                        .token(accessToken);
        if (refreshToken != null) {
            authorizationBuilder.refreshToken(refreshToken);
        }

        OAuth2Authorization authorization = authorizationBuilder.build();
        authorizationService.save(authorization);

        Map<String, Object> additionalParameters = Collections.emptyMap();

        return new OAuth2AccessTokenAuthenticationToken(
                registeredClient, clientPrincipal, accessToken, refreshToken, additionalParameters);
    }

    /**
     * Checks the username and password. Any refusal (wrong password, unknown, locked or disabled
     * account) is the same {@code invalid_grant} error (RFC 6749 section 5.2) with no description,
     * so the response never tells a locked account from a wrong password.
     */
    private Authentication authenticateResourceOwner(final String username, final String password) {
        try {
            return FactorAuthorities.remove(
                    authenticationManager.authenticate(
                            new UsernamePasswordAuthenticationToken(username, password)));
        } catch (InternalAuthenticationServiceException ex) {
            // Not a refusal of the credentials (for example the database is unreachable)
            throw ex;
        } catch (AuthenticationException ex) {
            throw new OAuth2AuthenticationException(
                    new OAuth2Error(OAuth2ErrorCodes.INVALID_GRANT), ex);
        }
    }

    private void verifySecondStep(final Authentication userAuth, final String code) {
        if (!mfaCodeVerifier.isRequired(userAuth.getName())) {
            return;
        }
        if (code == null || code.isBlank()) {
            throw new OAuth2AuthenticationException(
                    new OAuth2Error(
                            MFA_REQUIRED,
                            "Two-factor authentication is required: send the code in "
                                    + MFA_CODE_PARAMETER,
                            null));
        }
        if (!mfaCodeVerifier.verify(userAuth, code)) {
            throw new OAuth2AuthenticationException(
                    new OAuth2Error(
                            INVALID_MFA_CODE,
                            "The two-factor authentication code is not valid",
                            null));
        }
    }

    /** The opaque subject of the account just authenticated. */
    private String accountSubject(final Authentication userAuth) {
        if (userAuth.getPrincipal() instanceof User account && account.getSubject() != null) {
            return account.getSubject();
        }
        return userRepository
                .findSubjectByUsername(userAuth.getName())
                .orElseThrow(
                        () ->
                                new OAuth2AuthenticationException(
                                        new OAuth2Error(OAuth2ErrorCodes.INVALID_GRANT)));
    }

    @Override
    public boolean supports(final Class<?> authentication) {
        return OAuth2PasswordAuthenticationToken.class.isAssignableFrom(authentication);
    }

    /**
     * The principal is persisted with the authorization and read back through a restricted
     * deserialisation allowlist, so keep only the username and plain authorities: no credentials
     * and no JPA entity.
     */
    private static Authentication toStoredPrincipal(final Authentication userAuth) {
        List<SimpleGrantedAuthority> authorities =
                userAuth.getAuthorities().stream()
                        .map(authority -> new SimpleGrantedAuthority(authority.getAuthority()))
                        .toList();
        return UsernamePasswordAuthenticationToken.authenticated(
                userAuth.getName(), null, authorities);
    }

    private Authentication getAuthenticatedClient(
            final OAuth2PasswordAuthenticationToken authentication) {
        Authentication clientPrincipal = authentication.getPrincipal();
        if (!(clientPrincipal instanceof OAuth2ClientAuthenticationToken clientAuth)) {
            throw new OAuth2AuthenticationException(
                    new OAuth2Error(OAuth2ErrorCodes.INVALID_CLIENT));
        }
        if (!clientAuth.isAuthenticated()) {
            throw new OAuth2AuthenticationException(
                    new OAuth2Error(OAuth2ErrorCodes.INVALID_CLIENT));
        }
        return clientAuth;
    }

    private RegisteredClient getRegisteredClient(final Authentication clientPrincipal) {
        assert ((OAuth2ClientAuthenticationToken) clientPrincipal).getRegisteredClient() != null;
        String clientId =
                ((OAuth2ClientAuthenticationToken) clientPrincipal)
                        .getRegisteredClient()
                        .getClientId();
        RegisteredClient registeredClient = registeredClientRepository.findByClientId(clientId);
        if (registeredClient == null) {
            throw new OAuth2AuthenticationException(
                    new OAuth2Error(OAuth2ErrorCodes.INVALID_CLIENT));
        }
        return registeredClient;
    }

    /**
     * The requested scopes, or every client scope when none is requested, without {@code openid}.
     * This grant issues no ID token, and the refresh-token grant requires one for an authorization
     * that holds {@code openid}, so granting it would make the refresh token unusable.
     */
    private Set<String> resolveScopes(
            final RegisteredClient registeredClient, final String requestedScope) {
        Set<String> scopes;
        if (requestedScope == null || requestedScope.isBlank()) {
            scopes = new LinkedHashSet<>(registeredClient.getScopes());
        } else {
            scopes =
                    Arrays.stream(requestedScope.split(" "))
                            .map(String::trim)
                            .filter(s -> !s.isBlank())
                            .collect(Collectors.toCollection(LinkedHashSet::new));
            if (!registeredClient.getScopes().containsAll(scopes)) {
                throw new OAuth2AuthenticationException(
                        new OAuth2Error(OAuth2ErrorCodes.INVALID_SCOPE));
            }
        }
        scopes.remove(OidcScopes.OPENID);
        return Collections.unmodifiableSet(scopes);
    }

    @SuppressWarnings("unused")
    private Map<String, Object> jwtClaims(Object token) {
        if (token instanceof Jwt) {
            return ((Jwt) token).getClaims();
        }
        return Collections.emptyMap();
    }
}

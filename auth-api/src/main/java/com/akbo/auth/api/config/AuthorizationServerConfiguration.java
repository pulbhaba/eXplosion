package com.akbo.auth.api.config;

import com.akbo.auth.api.oauth.password.OAuth2PasswordAuthenticationProvider;
import com.akbo.auth.api.oauth.password.PasswordAuthenticationConverter;
import com.akbo.auth.api.oauth.publicclient.PublicClientRefreshAuthenticationConverter;
import com.akbo.auth.api.oauth.publicclient.PublicClientRefreshAuthenticationProvider;
import com.akbo.auth.api.oauth.publicclient.PublicClientRefreshTokenGenerator;
import com.akbo.auth.api.security.AuthorizePromptFilter;
import com.akbo.auth.api.security.ExpiredLoginSessionFilter;
import com.akbo.auth.api.security.mfa.MfaCodeVerifier;
import com.akbo.auth.api.service.TokenLogoutService;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Lazy;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.session.SessionRegistry;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2Token;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.config.annotation.web.configuration.OAuth2AuthorizationServerConfiguration;
import org.springframework.security.oauth2.server.authorization.config.annotation.web.configurers.OAuth2AuthorizationServerConfigurer;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.security.oauth2.server.authorization.token.DelegatingOAuth2TokenGenerator;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.JwtGenerator;
import org.springframework.security.oauth2.server.authorization.token.OAuth2AccessTokenGenerator;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.authentication.preauth.AbstractPreAuthenticatedProcessingFilter;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;

import java.time.Duration;
import java.time.format.DateTimeParseException;

@Configuration
public class AuthorizationServerConfiguration {

    @Bean
    @Order(Ordered.HIGHEST_PRECEDENCE)
    public SecurityFilterChain authorizationServerSecurityFilterChain(
            final HttpSecurity http,
            final OAuth2PasswordAuthenticationProvider passwordAuthenticationProvider,
            final RegisteredClientRepository registeredClientRepository,
            final AuthorizationServerSettings authorizationServerSettings,
            final SessionRegistry sessionRegistry)
            throws Exception {
        OAuth2AuthorizationServerConfiguration.applyDefaultSecurity(http);

        // Register password grant converter and provider on the token endpoint
        OAuth2AuthorizationServerConfigurer authorizationServerConfigurer =
                http.getConfigurer(OAuth2AuthorizationServerConfigurer.class);
        if (authorizationServerConfigurer != null) {
            authorizationServerConfigurer.tokenEndpoint(
                    tokenEndpoint ->
                            tokenEndpoint
                                    .accessTokenRequestConverter(
                                            new PasswordAuthenticationConverter())
                                    .authenticationProvider(passwordAuthenticationProvider));
            // Public (mobile) clients refresh and revoke tokens with client_id only
            authorizationServerConfigurer.clientAuthentication(
                    clientAuthentication ->
                            clientAuthentication
                                    .authenticationConverter(
                                            new PublicClientRefreshAuthenticationConverter(
                                                    authorizationServerSettings))
                                    .authenticationProvider(
                                            new PublicClientRefreshAuthenticationProvider(
                                                    registeredClientRepository)));
        }

        // A login session expired by a password change cannot authorise a new code: it is logged
        // out and sent back to the login page before the authorization endpoint runs
        http.addFilterBefore(
                new ExpiredLoginSessionFilter(sessionRegistry, "/login"),
                AbstractPreAuthenticatedProcessingFilter.class);

        // prompt=login and max_age=0 end the login session and show the login page before the
        // authorization endpoint runs; prompt=none without a session answers login_required
        http.addFilterBefore(
                new AuthorizePromptFilter(
                        registeredClientRepository,
                        sessionRegistry,
                        authorizationServerSettings.getAuthorizationEndpoint(),
                        "/login"),
                ExpiredLoginSessionFilter.class);

        // Send unauthenticated browsers hitting /oauth2/authorize to the hosted login page
        http.exceptionHandling(
                exceptions ->
                        exceptions.defaultAuthenticationEntryPointFor(
                                new LoginUrlAuthenticationEntryPoint("/login"),
                                createHtmlRequestMatcher()));

        return http.build();
    }

    @Bean
    public RegisteredClientRepository registeredClientRepository(
            final JdbcTemplate jdbcTemplate,
            final PasswordEncoder passwordEncoder,
            @Value("${app.auth.client-id:albedo-client}") final String clientId,
            @Value("${app.auth.client-secret:albedo-secret}") final String clientSecret,
            @Value("${app.auth.client-scopes:openid,profile,read,write}") final String scopes,
            @Value(
                            "${app.auth.client-redirect-uri:http://127.0.0.1:8080/login/oauth2/code/albedo-client}")
                    final String redirectUri,
            @Value("${app.auth.access-token-ttl:PT1H}") final String accessTokenTtlValue,
            @Value("${app.auth.refresh-token-ttl:PT12H}") final String refreshTokenTtlValue,
            @Value("${app.auth.mobile.client-id:albedo-mobile}") final String mobileClientId,
            @Value("${app.auth.mobile.redirect-uris:org.akbo.albedo.novels:/oauth2redirect}")
                    final String mobileRedirectUris,
            @Value("${app.auth.mobile.scopes:read,write}") final String mobileScopes,
            @Value("${app.auth.cli.client-id:albedo-cli}") final String cliClientId,
            @Value("${app.auth.cli.redirect-uris:http://127.0.0.1/callback}")
                    final String cliRedirectUris,
            @Value("${app.auth.cli.scopes:read,write}") final String cliScopes) {

        final Duration accessTokenTtl =
                parseDuration(accessTokenTtlValue, "app.auth.access-token-ttl");
        final Duration refreshTokenTtl =
                parseDuration(refreshTokenTtlValue, "app.auth.refresh-token-ttl");

        final TokenSettings tokenSettings =
                TokenSettings.builder()
                        .accessTokenTimeToLive(accessTokenTtl)
                        .refreshTokenTimeToLive(refreshTokenTtl)
                        .reuseRefreshTokens(true)
                        .build();

        final ClientSettings clientSettings =
                ClientSettings.builder()
                        .requireAuthorizationConsent(false)
                        .requireProofKey(false)
                        .build();

        @SuppressWarnings("deprecation")
        final RegisteredClient.Builder clientBuilder =
                RegisteredClient.withId(clientId)
                        .clientId(clientId)
                        .clientSecret(passwordEncoder.encode(clientSecret))
                        .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                        .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_POST)
                        .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
                        .authorizationGrantType(AuthorizationGrantType.PASSWORD)
                        .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                        .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                        .tokenSettings(tokenSettings)
                        .clientSettings(clientSettings)
                        .redirectUri(redirectUri);

        for (final String scope : scopes.split(",")) {
            final String trimmed = scope.trim();
            if (!trimmed.isEmpty()) {
                clientBuilder.scope(trimmed);
            }
        }

        final RegisteredClient registeredClient = clientBuilder.build();

        final JdbcRegisteredClientRepository repository =
                new JdbcRegisteredClientRepository(jdbcTemplate);
        if (repository.findByClientId(clientId) == null) {
            repository.save(registeredClient);
        }
        if (repository.findByClientId(mobileClientId) == null) {
            repository.save(
                    publicPkceClient(
                            mobileClientId,
                            mobileScopes,
                            mobileRedirectUris,
                            accessTokenTtl,
                            refreshTokenTtl));
        }
        // The command-line tool listens on a loopback address with an ephemeral port. For
        // loopback IP literals (127.0.0.1, [::1]) the framework ignores the port when matching
        // the redirect URI (RFC 8252 section 7.3), so one registered URI covers every port.
        if (repository.findByClientId(cliClientId) == null) {
            repository.save(
                    publicPkceClient(
                            cliClientId,
                            cliScopes,
                            cliRedirectUris,
                            accessTokenTtl,
                            refreshTokenTtl));
        }
        return repository;
    }

    /**
     * Public client for the native mobile apps and the command-line tool: no secret, PKCE required,
     * authorization code and refresh grants only, rotating refresh tokens.
     */
    private static RegisteredClient publicPkceClient(
            final String clientId,
            final String scopes,
            final String redirectUris,
            final Duration accessTokenTtl,
            final Duration refreshTokenTtl) {
        final RegisteredClient.Builder builder =
                RegisteredClient.withId(clientId)
                        .clientId(clientId)
                        .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
                        .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                        .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                        .tokenSettings(
                                TokenSettings.builder()
                                        .accessTokenTimeToLive(accessTokenTtl)
                                        .refreshTokenTimeToLive(refreshTokenTtl)
                                        .reuseRefreshTokens(false)
                                        .build())
                        .clientSettings(
                                ClientSettings.builder()
                                        .requireAuthorizationConsent(false)
                                        .requireProofKey(true)
                                        .build());

        for (final String redirectUri : redirectUris.split(",")) {
            final String trimmed = redirectUri.trim();
            if (!trimmed.isEmpty()) {
                builder.redirectUri(trimmed);
            }
        }
        for (final String scope : scopes.split(",")) {
            final String trimmed = scope.trim();
            if (!trimmed.isEmpty()) {
                builder.scope(trimmed);
            }
        }
        return builder.build();
    }

    /**
     * Same generators as the framework default, except that public clients also receive a refresh
     * token (the default withholds it) and access tokens carry the {@code roles} claim. Refresh
     * tokens for the public clients rotate on every use.
     */
    @Bean
    public OAuth2TokenGenerator<OAuth2Token> tokenGenerator(
            final org.springframework.security.oauth2.jwt.JwtEncoder jwtEncoder,
            final OAuth2TokenCustomizer<JwtEncodingContext> rolesClaimCustomizer) {
        final JwtGenerator jwtGenerator = new JwtGenerator(jwtEncoder);
        jwtGenerator.setJwtCustomizer(rolesClaimCustomizer);
        final OAuth2AccessTokenGenerator accessTokenGenerator = new OAuth2AccessTokenGenerator();
        return new DelegatingOAuth2TokenGenerator(
                jwtGenerator, accessTokenGenerator, new PublicClientRefreshTokenGenerator());
    }

    @Bean
    public AuthorizationServerSettings authorizationServerSettings(
            @Value("${app.auth.issuer:http://localhost:8080}") final String issuer) {
        return AuthorizationServerSettings.builder().issuer(issuer).build();
    }

    @Bean
    public org.springframework.security.oauth2.jwt.JwtDecoder jwtDecoder(
            JWKSource<SecurityContext> jwkSource, TokenLogoutService tokenLogoutService) {
        final org.springframework.security.oauth2.jwt.JwtDecoder jwtDecoder =
                OAuth2AuthorizationServerConfiguration.jwtDecoder(jwkSource);
        if (jwtDecoder
                instanceof org.springframework.security.oauth2.jwt.NimbusJwtDecoder decoder) {
            decoder.setJwtValidator(
                    new DelegatingOAuth2TokenValidator<>(
                            JwtValidators.createDefault(),
                            revokedJwtValidator(tokenLogoutService)));
        }
        return jwtDecoder;
    }

    @Bean
    public OAuth2AuthorizationService authorizationService(
            final JdbcTemplate jdbcTemplate,
            final RegisteredClientRepository registeredClientRepository) {
        return new JdbcOAuth2AuthorizationService(jdbcTemplate, registeredClientRepository);
    }

    @Bean
    public OAuth2AuthorizationConsentService authorizationConsentService(
            final JdbcTemplate jdbcTemplate,
            final RegisteredClientRepository registeredClientRepository) {
        return new JdbcOAuth2AuthorizationConsentService(jdbcTemplate, registeredClientRepository);
    }

    @Bean
    public OAuth2PasswordAuthenticationProvider passwordAuthenticationProvider(
            @Lazy final AuthenticationManager authenticationManager,
            final OAuth2AuthorizationService authorizationService,
            final RegisteredClientRepository registeredClientRepository,
            final org.springframework.security.oauth2.jwt.JwtEncoder jwtEncoder,
            final AuthorizationServerSettings authorizationServerSettings,
            final MfaCodeVerifier mfaCodeVerifier) {
        return new OAuth2PasswordAuthenticationProvider(
                authenticationManager,
                authorizationService,
                registeredClientRepository,
                jwtEncoder,
                authorizationServerSettings,
                mfaCodeVerifier);
    }

    private static MediaTypeRequestMatcher createHtmlRequestMatcher() {
        final MediaTypeRequestMatcher matcher = new MediaTypeRequestMatcher(MediaType.TEXT_HTML);
        matcher.setIgnoredMediaTypes(java.util.Set.of(MediaType.ALL));
        return matcher;
    }

    private static Duration parseDuration(final String value, final String propertyName) {
        try {
            return Duration.parse(value);
        } catch (final DateTimeParseException ex) {
            throw new IllegalArgumentException(
                    "Invalid duration for property '" + propertyName + "': " + value, ex);
        }
    }

    private static OAuth2TokenValidator<org.springframework.security.oauth2.jwt.Jwt>
            revokedJwtValidator(final TokenLogoutService tokenLogoutService) {
        return jwt -> {
            if (!tokenLogoutService.isAccessTokenRevoked(jwt)) {
                return OAuth2TokenValidatorResult.success();
            }

            return OAuth2TokenValidatorResult.failure(
                    new OAuth2Error(
                            OAuth2ErrorCodes.INVALID_TOKEN, "Token has been revoked", null));
        };
    }
}

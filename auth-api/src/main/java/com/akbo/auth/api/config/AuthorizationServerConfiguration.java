package com.akbo.auth.api.config;

import com.akbo.auth.api.oauth.ClientAudiences;
import com.akbo.auth.api.oauth.ClientSubjects;
import com.akbo.auth.api.oauth.oidc.AccountUserInfoMapper;
import com.akbo.auth.api.oauth.oidc.SessionAuthTimeTokenGenerator;
import com.akbo.auth.api.oauth.password.OAuth2PasswordAuthenticationProvider;
import com.akbo.auth.api.oauth.password.PasswordAuthenticationConverter;
import com.akbo.auth.api.oauth.publicclient.PublicClientRefreshAuthenticationConverter;
import com.akbo.auth.api.oauth.publicclient.PublicClientRefreshAuthenticationProvider;
import com.akbo.auth.api.oauth.publicclient.PublicClientRefreshTokenGenerator;
import com.akbo.auth.api.security.AuthorizePromptFilter;
import com.akbo.auth.api.security.BearerChallengeEntryPoint;
import com.akbo.auth.api.security.DirectVisitFilter;
import com.akbo.auth.api.security.ExpiredLoginSessionFilter;
import com.akbo.auth.api.security.SignedOutPageHandler;
import com.akbo.auth.api.security.mfa.MfaCodeVerifier;
import com.akbo.auth.api.service.TokenLogoutService;
import com.akbo.auth.api.service.UserService;
import com.akbo.auth.dao.repository.UserRepository;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Lazy;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.OAuth2AuthorizationServerConfiguration;
import org.springframework.security.core.session.SessionRegistry;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2Token;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.oidc.OidcProviderConfiguration;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.token.DelegatingOAuth2TokenGenerator;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.JwtGenerator;
import org.springframework.security.oauth2.server.authorization.token.OAuth2AccessTokenGenerator;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator;
import org.springframework.security.oauth2.server.resource.web.BearerTokenResolver;
import org.springframework.security.oauth2.server.resource.web.DefaultBearerTokenResolver;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.DelegatingAuthenticationEntryPoint;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.authentication.preauth.AbstractPreAuthenticatedProcessingFilter;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;

import java.util.List;

@Configuration
@EnableConfigurationProperties(AuthClientsProperties.class)
public class AuthorizationServerConfiguration {

    /** Scopes advertised in the discovery document besides {@code openid}. */
    private static final List<String> OIDC_SCOPES = List.of(OidcScopes.PROFILE, OidcScopes.EMAIL);

    @Bean
    @Order(Ordered.HIGHEST_PRECEDENCE)
    public SecurityFilterChain authorizationServerSecurityFilterChain(
            final HttpSecurity http,
            final OAuth2PasswordAuthenticationProvider passwordAuthenticationProvider,
            final RegisteredClientRepository registeredClientRepository,
            final AuthorizationServerSettings authorizationServerSettings,
            final SessionRegistry sessionRegistry,
            final UserService userService,
            @Value("${" + DirectVisitFilter.PROPERTY + "}") final String applicationSignInUrl)
            throws Exception {
        http.oauth2AuthorizationServer(
                        authorizationServer -> {
                            http.securityMatcher(authorizationServer.getEndpointsMatcher());
                            // Since Spring Security 7 the device endpoints are only served when
                            // asked for
                            authorizationServer.deviceAuthorizationEndpoint(
                                    Customizer.withDefaults());
                            // Register password grant converter and provider on the token endpoint
                            authorizationServer.tokenEndpoint(
                                    tokenEndpoint ->
                                            tokenEndpoint
                                                    .accessTokenRequestConverter(
                                                            new PasswordAuthenticationConverter())
                                                    .authenticationProvider(
                                                            passwordAuthenticationProvider));
                            // Public (mobile) clients refresh and revoke tokens with client_id only
                            authorizationServer.clientAuthentication(
                                    clientAuthentication ->
                                            clientAuthentication
                                                    .authenticationConverter(
                                                            new PublicClientRefreshAuthenticationConverter(
                                                                    authorizationServerSettings))
                                                    .authenticationProvider(
                                                            new PublicClientRefreshAuthenticationProvider(
                                                                    registeredClientRepository)));
                            // OpenID Provider: discovery, ID tokens for openid requests, userinfo
                            // and RP-initiated logout (end-session). Dynamic client registration
                            // stays disabled.
                            authorizationServer.oidc(
                                    oidc ->
                                            oidc.providerConfigurationEndpoint(
                                                            endpoint ->
                                                                    endpoint
                                                                            .providerConfigurationCustomizer(
                                                                                    AuthorizationServerConfiguration
                                                                                            ::advertiseScopes))
                                                    .logoutEndpoint(
                                                            endpoint -> {
                                                                if (!applicationSignInUrl
                                                                        .isBlank()) {
                                                                    endpoint.logoutResponseHandler(
                                                                            new SignedOutPageHandler());
                                                                }
                                                            })
                                                    .userInfoEndpoint(
                                                            userInfo ->
                                                                    userInfo.userInfoMapper(
                                                                            new AccountUserInfoMapper(
                                                                                    userService,
                                                                                    registeredClientRepository))));
                        })
                .authorizeHttpRequests(requests -> requests.anyRequest().authenticated())
                .cors(Customizer.withDefaults());

        // The userinfo endpoint authenticates the caller with its access token. Bearer tokens
        // are read only on userinfo, so an access token never authenticates any other endpoint
        // of this chain. Only userinfo answers a missing or bad token with a Bearer challenge;
        // every other endpoint keeps sending unauthenticated callers to the hosted login page,
        // whatever they accept.
        http.oauth2ResourceServer(
                resourceServer ->
                        resourceServer
                                .jwt(Customizer.withDefaults())
                                .bearerTokenResolver(
                                        userInfoBearerTokenResolver(
                                                authorizationServerSettings
                                                        .getOidcUserInfoEndpoint()))
                                .authenticationEntryPoint(
                                        userInfoEntryPoint(
                                                authorizationServerSettings
                                                        .getOidcUserInfoEndpoint())));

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
                                loginPage(), createHtmlRequestMatcher()));

        return http.build();
    }

    /**
     * Clients are stored in the database and provisioned from {@code app.auth.clients} at startup
     * (see {@link ConfiguredClientProvisioner}). Without configured clients none is registered.
     */
    @Bean
    public RegisteredClientRepository registeredClientRepository(
            final JdbcTemplate jdbcTemplate,
            final PasswordEncoder passwordEncoder,
            final AuthClientsProperties authClientsProperties) {
        final JdbcRegisteredClientRepository repository =
                new JdbcRegisteredClientRepository(jdbcTemplate);
        new ConfiguredClientProvisioner(authClientsProperties, passwordEncoder)
                .provision(repository);
        return repository;
    }

    /**
     * Same generators as the framework default, except that public clients also receive a refresh
     * token (the default withholds it) and access tokens carry the {@code roles} claim and the
     * client's configured audiences as {@code aud}. ID tokens keep the framework's {@code aud}, the
     * client id, as OpenID Connect requires. Access and ID tokens of an account carry the subject
     * of the client's subject type and the username as {@code preferred_username}. Refresh tokens
     * for the public clients rotate on every use.
     */
    @Bean
    public OAuth2TokenGenerator<OAuth2Token> tokenGenerator(
            final org.springframework.security.oauth2.jwt.JwtEncoder jwtEncoder,
            final OAuth2TokenCustomizer<JwtEncodingContext> rolesClaimCustomizer,
            final UserRepository userRepository) {
        final JwtGenerator jwtGenerator = new JwtGenerator(jwtEncoder);
        jwtGenerator.setJwtCustomizer(
                context -> {
                    rolesClaimCustomizer.customize(context);
                    if (OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType())) {
                        context.getClaims()
                                .audience(ClientAudiences.of(context.getRegisteredClient()));
                    }
                    applyAccountSubject(context, userRepository);
                });
        final OAuth2AccessTokenGenerator accessTokenGenerator = new OAuth2AccessTokenGenerator();
        return new DelegatingOAuth2TokenGenerator(
                new SessionAuthTimeTokenGenerator<>(jwtGenerator),
                accessTokenGenerator,
                new PublicClientRefreshTokenGenerator());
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
            final MfaCodeVerifier mfaCodeVerifier,
            final UserRepository userRepository) {
        return new OAuth2PasswordAuthenticationProvider(
                authenticationManager,
                authorizationService,
                registeredClientRepository,
                jwtEncoder,
                authorizationServerSettings,
                mfaCodeVerifier,
                userRepository);
    }

    /**
     * Sets {@code sub} of an account's access or ID token to the subject of the client's subject
     * type and adds the username as {@code preferred_username}. The framework's default {@code sub}
     * is the principal name, the username, which the authorization keeps as its principal name.
     * Client-credentials tokens keep the client id as {@code sub}.
     */
    private static void applyAccountSubject(
            final JwtEncodingContext context, final UserRepository userRepository) {
        final boolean accessToken = OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType());
        final boolean idToken =
                OidcParameterNames.ID_TOKEN.equals(context.getTokenType().getValue());
        if ((!accessToken && !idToken)
                || AuthorizationGrantType.CLIENT_CREDENTIALS.equals(
                        context.getAuthorizationGrantType())) {
            return;
        }
        final String username = context.getPrincipal().getName();
        final String subject =
                ClientSubjects.subject(
                        context.getRegisteredClient(),
                        username,
                        () ->
                                userRepository
                                        .findSubjectByUsername(username)
                                        // The account no longer exists: no new token
                                        .orElseThrow(
                                                () ->
                                                        new OAuth2AuthenticationException(
                                                                new OAuth2Error(
                                                                        OAuth2ErrorCodes
                                                                                .INVALID_GRANT))));
        context.getClaims().subject(subject).claim(ClientSubjects.PREFERRED_USERNAME, username);
    }

    private static void advertiseScopes(final OidcProviderConfiguration.Builder configuration) {
        configuration.scopes(scopes -> scopes.addAll(OIDC_SCOPES));
    }

    private static BearerTokenResolver userInfoBearerTokenResolver(final String userInfoEndpoint) {
        final RequestMatcher userInfo =
                PathPatternRequestMatcher.withDefaults().matcher(userInfoEndpoint);
        final DefaultBearerTokenResolver delegate = new DefaultBearerTokenResolver();
        return request -> userInfo.matches(request) ? delegate.resolve(request) : null;
    }

    private static AuthenticationEntryPoint userInfoEntryPoint(final String userInfoEndpoint) {
        return DelegatingAuthenticationEntryPoint.builder()
                .addEntryPointFor(
                        new BearerChallengeEntryPoint(),
                        PathPatternRequestMatcher.withDefaults().matcher(userInfoEndpoint))
                .defaultEntryPoint(loginPage())
                .build();
    }

    private static LoginUrlAuthenticationEntryPoint loginPage() {
        final LoginUrlAuthenticationEntryPoint entryPoint =
                new LoginUrlAuthenticationEntryPoint("/login");
        // Redirects keep naming the full URL; Spring Security 7 would send only the path
        entryPoint.setFavorRelativeUris(false);
        return entryPoint;
    }

    private static MediaTypeRequestMatcher createHtmlRequestMatcher() {
        final MediaTypeRequestMatcher matcher = new MediaTypeRequestMatcher(MediaType.TEXT_HTML);
        matcher.setIgnoredMediaTypes(java.util.Set.of(MediaType.ALL));
        return matcher;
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

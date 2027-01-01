package com.akbo.auth.api.config;

import static org.springframework.security.config.Customizer.withDefaults;
import com.akbo.auth.api.oauth.AccountJwtAuthenticationConverter;
import com.akbo.auth.api.oauth.AccountNameClaim;
import com.akbo.auth.api.security.BearerChallengeEntryPoint;
import com.akbo.auth.api.security.DirectVisitFilter;
import com.akbo.auth.api.security.ErrorPageRequestCache;
import com.akbo.auth.api.security.FactorAuthorities;
import com.akbo.auth.api.security.LoginPageQueryFilter;
import com.akbo.auth.api.security.LoginPageResetLinkFilter;
import com.akbo.auth.api.security.mfa.MfaCodeVerifier;
import com.akbo.auth.api.security.mfa.MfaEnforcingAuthenticationProvider;
import com.akbo.auth.api.security.mfa.MfaLoginFailureHandler;
import com.akbo.auth.api.security.mfa.MfaLoginFilter;
import com.akbo.auth.api.security.mfa.MfaSocialLoginSuccessHandler;
import com.akbo.auth.api.service.UserService;
import com.akbo.auth.api.service.impl.FederatedIdentityOAuth2UserService;
import com.akbo.auth.dao.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.health.actuate.endpoint.HealthEndpoint;
import org.springframework.boot.security.autoconfigure.actuate.web.servlet.EndpointRequest;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.core.convert.converter.Converter;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.config.ObjectPostProcessor;
import org.springframework.security.config.annotation.authentication.builders.AuthenticationManagerBuilder;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.annotation.web.configurers.DefaultLoginPageConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolderStrategy;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.security.core.session.SessionRegistry;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsPasswordService;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.client.web.OAuth2LoginAuthenticationFilter;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter;
import org.springframework.security.oauth2.server.resource.web.OAuth2ProtectedResourceMetadataFilter;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.DefaultSecurityFilterChain;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.security.web.authentication.DelegatingAuthenticationEntryPoint;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.authentication.SavedRequestAwareAuthenticationSuccessHandler;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.authentication.ui.DefaultLoginPageGeneratingFilter;
import org.springframework.security.web.authentication.www.BasicAuthenticationEntryPoint;
import org.springframework.security.web.context.DelegatingSecurityContextRepository;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.RequestAttributeSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.security.web.util.matcher.RequestHeaderRequestMatcher;

import java.time.Clock;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.stream.Collectors;

@Configuration
@RequiredArgsConstructor
@EnableConfigurationProperties({
    SocialLoginProperties.class,
    RateLimitProperties.class,
    AccountLockoutProperties.class
})
public class BasicAuthWebSecurityConfiguration {

    private final SocialLoginProperties socialLoginProperties;

    @Value("${app.auth.password-reset.sign-in-link}")
    private boolean passwordResetSignInLink;

    @Value("${" + DirectVisitFilter.PROPERTY + "}")
    private String applicationSignInUrl;

    /**
     * The JSON API under {@code /admin/**} and {@code /user/**} accepts bearer tokens only. It is
     * stateless and offers neither form login nor HTTP Basic, so credentials a browser attaches on
     * its own (the hosted-login session cookie, cached Basic credentials) never authorise a call
     * and cross-site request forgery is not a vector.
     */
    @Bean
    @Order(Ordered.HIGHEST_PRECEDENCE + 1)
    public SecurityFilterChain apiFilterChain(
            final HttpSecurity http,
            final RegisteredClientRepository registeredClientRepository,
            final AccountJwtAuthenticationConverter accountJwtAuthenticationConverter)
            throws Exception {
        http.securityMatcher("/admin/**", "/user/**")
                .authorizeHttpRequests(
                        requests ->
                                requests.requestMatchers("/admin/**")
                                        .hasRole("ADMIN")
                                        .anyRequest()
                                        .access(userAccount(registeredClientRepository)))
                .sessionManagement(
                        session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .csrf(AbstractHttpConfigurer::disable)
                .cors(withDefaults())
                .oauth2ResourceServer(
                        oauth2 ->
                                oauth2.authenticationEntryPoint(new BearerChallengeEntryPoint())
                                        .jwt(
                                                jwt ->
                                                        jwt.jwtAuthenticationConverter(
                                                                accountJwtAuthenticationConverter)));
        return http.build();
    }

    /**
     * Self-service endpoints act on a user account. A token whose subject is a registered OAuth
     * client (for example one issued by the {@code client_credentials} grant) is not an account,
     * even when an account happens to share the client's id.
     */
    private static AuthorizationManager<RequestAuthorizationContext> userAccount(
            final RegisteredClientRepository registeredClientRepository) {
        return (authentication, context) -> {
            final Authentication caller = authentication.get();
            return new AuthorizationDecision(
                    caller != null
                            && caller.isAuthenticated()
                            && !(caller instanceof AnonymousAuthenticationToken)
                            && registeredClientRepository.findByClientId(caller.getName()) == null);
        };
    }

    @Bean
    public SecurityFilterChain filterChain(
            HttpSecurity http,
            ApplicationContext context,
            UserService userService,
            SessionRegistry sessionRegistry,
            MfaCodeVerifier mfaCodeVerifier,
            Clock clock,
            PasswordEncoder passwordEncoder,
            UserDetailsPasswordService passwordUpgrades,
            AccountJwtAuthenticationConverter accountJwtAuthenticationConverter)
            throws Exception {
        // Form login and HTTP Basic authenticate through the chain's own manager (which also
        // carries the JWT resource-server provider), so register the user lookup on the chain. The
        // manager also publishes the events that drive account lockout. For an account with MFA a
        // right password does not authenticate: form login continues to the code form and HTTP
        // Basic is refused.
        UserDetailsService accounts =
                username -> toPrincipal(userService.loadUserByUsername(username));
        DaoAuthenticationProvider passwordProvider = new DaoAuthenticationProvider(accounts);
        passwordProvider.setPasswordEncoder(passwordEncoder);
        // A right password whose stored hash is outdated is re-encoded with the configured
        // algorithm; the principal stays the plain user type
        passwordProvider.setUserDetailsPasswordService(
                (user, newPassword) ->
                        toPrincipal(passwordUpgrades.updatePassword(user, newPassword)));
        http.authenticationProvider(
                new MfaEnforcingAuthenticationProvider(passwordProvider, mfaCodeVerifier));

        // One repository for form login, social login and the second step, so all three keep
        // the signed-in context in the same place
        SecurityContextRepository securityContextRepository =
                new DelegatingSecurityContextRepository(
                        new RequestAttributeSecurityContextRepository(),
                        new HttpSessionSecurityContextRepository());
        MfaLoginFilter mfaLoginFilter =
                new MfaLoginFilter(
                        mfaCodeVerifier,
                        accounts,
                        sessionRegistry,
                        securityContextRepository,
                        context,
                        clock);

        http.authorizeHttpRequests(
                        requests ->
                                requests.requestMatchers(
                                                "/public/**",
                                                "/login/**",
                                                "/oauth2/**",
                                                "/password-reset/**")
                                        .permitAll()
                                        // Health and its probe groups: status only, unless ADMIN
                                        .requestMatchers(EndpointRequest.to(HealthEndpoint.class))
                                        .permitAll()
                                        .requestMatchers(EndpointRequest.toAnyEndpoint())
                                        .hasRole("ADMIN")
                                        .anyRequest()
                                        .authenticated())
                .securityContext(
                        securityContext ->
                                securityContext.securityContextRepository(
                                        securityContextRepository))
                // The API is stateless; CSRF protection applies only to the hosted login forms
                .csrf(
                        csrf ->
                                csrf.requireCsrfProtectionMatcher(
                                        new OrRequestMatcher(
                                                PathPatternRequestMatcher.withDefaults()
                                                        .matcher(HttpMethod.POST, "/login"),
                                                PathPatternRequestMatcher.withDefaults()
                                                        .matcher(
                                                                HttpMethod.POST,
                                                                MfaLoginFilter.MFA_LOGIN_URL),
                                                PathPatternRequestMatcher.withDefaults()
                                                        .matcher(
                                                                HttpMethod.POST,
                                                                "/password-reset/**"))))
                .cors(withDefaults())
                .httpBasic(basic -> basic.authenticationEntryPoint(basicChallenge()))
                .formLogin(
                        form ->
                                // Set on the filter, not with failureHandler(): that would make the
                                // generated page stop answering /login?error, and the refused
                                // request would then replace the one that sign-in returns to
                                form.withObjectPostProcessor(
                                                failureHandler(
                                                        new MfaLoginFailureHandler(
                                                                mfaLoginFilter,
                                                                // One message for every failure, so
                                                                // a locked account is not given
                                                                // away
                                                                (request, response, exception) ->
                                                                        response.sendRedirect(
                                                                                request
                                                                                                .getContextPath()
                                                                                        + "/login?error"))))
                                        .withObjectPostProcessor(fullLoginPageUrl()))
                // The second step of the hosted login, after the CSRF filter
                .addFilterBefore(mfaLoginFilter, UsernamePasswordAuthenticationFilter.class)
                // Track login sessions per account (in the shared session store, see
                // SessionConfiguration) so a password change can end them on every replica
                .sessionManagement(
                        session ->
                                session.maximumSessions(-1)
                                        .sessionRegistry(sessionRegistry)
                                        .expiredUrl("/login"))
                .oauth2ResourceServer(
                        oauth2 ->
                                oauth2.authenticationEntryPoint(new BearerChallengeEntryPoint())
                                        .jwt(
                                                jwt ->
                                                        jwt.jwtAuthenticationConverter(
                                                                accountJwtAuthenticationConverter)));

        http.with(ErrorPageRequestCache.configurer(), withDefaults());
        http.getConfigurer(DefaultLoginPageConfigurer.class)
                .withObjectPostProcessor(editableUsername());
        if (!applicationSignInUrl.isBlank()) {
            http.addFilterBefore(
                    new DirectVisitFilter(applicationSignInUrl),
                    DefaultLoginPageGeneratingFilter.class);
        }
        http.addFilterBefore(new LoginPageQueryFilter(), DefaultLoginPageGeneratingFilter.class);

        if (passwordResetSignInLink) {
            http.addFilterBefore(
                    new LoginPageResetLinkFilter(), DefaultLoginPageGeneratingFilter.class);
        }

        if (socialLoginProperties.isEnabled()) {
            try {
                FederatedIdentityOAuth2UserService federatedIdentityOAuth2UserService =
                        context.getBean(FederatedIdentityOAuth2UserService.class);
                // An account with MFA takes the same second step after the social login
                http.oauth2Login(
                        oauth2 ->
                                oauth2.withObjectPostProcessor(fullLoginPageUrl())
                                        .withObjectPostProcessor(socialLoginWithoutFactors())
                                        .userInfoEndpoint(
                                                // OAuth 2.0 and OpenID Connect providers alike
                                                // reach local accounts
                                                userInfo ->
                                                        userInfo.userService(
                                                                        federatedIdentityOAuth2UserService)
                                                                .oidcUserService(
                                                                        federatedIdentityOAuth2UserService
                                                                                ::loadOidcUser))
                                        .successHandler(
                                                new MfaSocialLoginSuccessHandler(
                                                        mfaCodeVerifier,
                                                        mfaLoginFilter,
                                                        sessionRegistry,
                                                        securityContextRepository,
                                                        new SavedRequestAwareAuthenticationSuccessHandler())));
            } catch (Exception e) {
                // Social login is enabled but the required beans are not present (e.g. missing
                // oauth2 client config)
                // We just log it and proceed without social login
            }
        }

        return withoutResourceMetadata(http.build());
    }

    /**
     * Spring Security 7 adds an endpoint with OAuth 2.0 protected resource metadata to every chain
     * that accepts bearer tokens, and has no switch for it. This service does not publish it.
     */
    private static SecurityFilterChain withoutResourceMetadata(
            final DefaultSecurityFilterChain chain) {
        return new DefaultSecurityFilterChain(
                chain.getRequestMatcher(),
                chain.getFilters().stream()
                        .filter(
                                filter ->
                                        !(filter instanceof OAuth2ProtectedResourceMetadataFilter))
                        .toList());
    }

    /** The default challenge of HTTP Basic, without the charset that Spring Security 7.1 added. */
    private static AuthenticationEntryPoint basicChallenge() {
        final BasicAuthenticationEntryPoint challenge = new BasicAuthenticationEntryPoint();
        challenge.setRealmName("Realm");
        challenge.setCharset(null);
        return DelegatingAuthenticationEntryPoint.builder()
                .addEntryPointFor(
                        new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED),
                        new RequestHeaderRequestMatcher("X-Requested-With", "XMLHttpRequest"))
                .defaultEntryPoint(challenge)
                .build();
    }

    /**
     * Spring Security 7 fixes the username on the login page to the signed-in account. The page
     * stays as it was, so another account can sign in.
     */
    private static ObjectPostProcessor<DefaultLoginPageGeneratingFilter> editableUsername() {
        return new ObjectPostProcessor<>() {
            @Override
            public <O extends DefaultLoginPageGeneratingFilter> O postProcess(final O page) {
                page.setSecurityContextHolderStrategy(new NobodySignedIn());
                return page;
            }
        };
    }

    private static ObjectPostProcessor<OAuth2LoginAuthenticationFilter>
            socialLoginWithoutFactors() {
        return new ObjectPostProcessor<>() {
            @Override
            public <O extends OAuth2LoginAuthenticationFilter> O postProcess(final O filter) {
                filter.setAuthenticationResultConverter(
                        login ->
                                new OAuth2AuthenticationToken(
                                        login.getPrincipal(),
                                        FactorAuthorities.without(login.getAuthorities()),
                                        login.getClientRegistration().getRegistrationId()));
                return filter;
            }
        };
    }

    /** Redirects to the login page keep naming the full URL; Spring Security 7 sends the path. */
    private static ObjectPostProcessor<LoginUrlAuthenticationEntryPoint> fullLoginPageUrl() {
        return new ObjectPostProcessor<>() {
            @Override
            public <O extends LoginUrlAuthenticationEntryPoint> O postProcess(final O entryPoint) {
                entryPoint.setFavorRelativeUris(false);
                return entryPoint;
            }
        };
    }

    private static ObjectPostProcessor<UsernamePasswordAuthenticationFilter> failureHandler(
            final AuthenticationFailureHandler handler) {
        return new ObjectPostProcessor<>() {
            @Override
            public <O extends UsernamePasswordAuthenticationFilter> O postProcess(final O filter) {
                filter.setAuthenticationFailureHandler(handler);
                return filter;
            }
        };
    }

    @Bean
    public JwtAuthenticationConverter jwtAuthenticationConverter() {
        JwtGrantedAuthoritiesConverter scopeAuthorities = new JwtGrantedAuthoritiesConverter();
        Converter<Jwt, Collection<GrantedAuthority>> authoritiesConverter =
                jwt -> {
                    Collection<GrantedAuthority> authorities =
                            new ArrayList<>(scopeAuthorities.convert(jwt));
                    List<String> roles = jwt.getClaimAsStringList("roles");

                    if (roles != null) {
                        roles.stream().map(SimpleGrantedAuthority::new).forEach(authorities::add);
                    }

                    return authorities;
                };

        JwtAuthenticationConverter jwtAuthenticationConverter = new JwtAuthenticationConverter();
        jwtAuthenticationConverter.setJwtGrantedAuthoritiesConverter(authoritiesConverter);
        return jwtAuthenticationConverter;
    }

    /**
     * Names a bearer-token caller after its account's current username, finding the account by its
     * immutable subject when the token carries an opaque one, with the authorities of {@link
     * #jwtAuthenticationConverter()}.
     */
    @Bean
    public AccountJwtAuthenticationConverter accountJwtAuthenticationConverter(
            final UserRepository userRepository) {
        return new AccountJwtAuthenticationConverter(jwtAuthenticationConverter(), userRepository);
    }

    /**
     * Manager of the password grant. Like the hosted login, it re-encodes an outdated password hash
     * after a successful sign-in.
     */
    @Bean
    public AuthenticationManager authenticationManager(
            HttpSecurity http,
            UserService userService,
            PasswordEncoder passwordEncoder,
            UserDetailsPasswordService passwordUpgrades)
            throws Exception {
        AuthenticationManagerBuilder builder =
                http.getSharedObject(AuthenticationManagerBuilder.class);
        builder.userDetailsService(userService)
                .passwordEncoder(passwordEncoder)
                .userDetailsPasswordManager(passwordUpgrades);
        return builder.build();
    }

    /**
     * Authorization-code flow persists the authenticated principal with the authorization, and only
     * Spring Security's own user type is safe to serialise there, so expose the account as a plain
     * {@link org.springframework.security.core.userdetails.User}.
     */
    private static UserDetails toPrincipal(UserDetails account) {
        return new org.springframework.security.core.userdetails.User(
                account.getUsername(),
                account.getPassword(),
                account.isEnabled(),
                account.isAccountNonExpired(),
                account.isCredentialsNonExpired(),
                account.isAccountNonLocked(),
                account.getAuthorities().stream()
                        .map(authority -> new SimpleGrantedAuthority(authority.getAuthority()))
                        .toList());
    }

    /**
     * Adds the same {@code roles} and {@code name} claims the password grant issues to tokens built
     * by the framework (authorization-code and refresh-token grants). Both are read from the
     * database at issue time rather than from the principal stored at login, so a role or display
     * name change takes effect on the next refresh. An account that no longer exists or can no
     * longer sign in is refused a new token. Client-credentials tokens carry the client's own
     * authorities and no {@code name}.
     */
    @Bean
    public OAuth2TokenCustomizer<JwtEncodingContext> rolesClaimCustomizer(
            final UserService userService) {
        return context -> {
            if (!OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType())) {
                return;
            }
            final Collection<? extends GrantedAuthority> authorities;
            if (AuthorizationGrantType.CLIENT_CREDENTIALS.equals(
                    context.getAuthorizationGrantType())) {
                authorities = context.getPrincipal().getAuthorities();
            } else {
                final String username = context.getPrincipal().getName();
                final UserDetails account = currentAccount(userService, username);
                authorities = account.getAuthorities();
                context.getClaims()
                        .claim(AccountNameClaim.CLAIM, AccountNameClaim.of(account, username));
            }
            // A mutable list: the persisted claims are deserialised with a restricted allowlist
            context.getClaims()
                    .claim(
                            "roles",
                            authorities.stream()
                                    .map(GrantedAuthority::getAuthority)
                                    .sorted()
                                    .collect(Collectors.toCollection(ArrayList::new)));
        };
    }

    private static UserDetails currentAccount(
            final UserService userService, final String username) {
        final UserDetails account;
        try {
            account = userService.loadUserByUsername(username);
        } catch (UsernameNotFoundException ex) {
            throw new OAuth2AuthenticationException(
                    new OAuth2Error(OAuth2ErrorCodes.INVALID_GRANT));
        }
        if (!account.isEnabled()
                || !account.isAccountNonLocked()
                || !account.isAccountNonExpired()
                || !account.isCredentialsNonExpired()) {
            throw new OAuth2AuthenticationException(
                    new OAuth2Error(OAuth2ErrorCodes.INVALID_GRANT));
        }
        return account;
    }

    private static final class NobodySignedIn implements SecurityContextHolderStrategy {

        @Override
        public SecurityContext getContext() {
            return createEmptyContext();
        }

        @Override
        public SecurityContext createEmptyContext() {
            return new SecurityContextImpl();
        }

        @Override
        public void setContext(final SecurityContext context) {
            // Never holds a context
        }

        @Override
        public void clearContext() {
            // Never holds a context
        }
    }
}

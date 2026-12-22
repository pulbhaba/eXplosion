package com.akbo.auth.api.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import com.akbo.auth.api.config.ConfiguredClientProvisionerTest.FakeRepository;
import com.akbo.auth.api.oauth.ClientAudiences;
import com.akbo.auth.api.oauth.ClientSubjects;
import com.akbo.auth.api.oauth.ClientSubjects.SubjectType;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.env.PropertiesPropertySourceLoader;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.core.env.MutablePropertySources;
import org.springframework.core.env.PropertySource;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.core.env.SystemEnvironmentPropertySource;
import org.springframework.core.io.ClassPathResource;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;

import java.io.IOException;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * The {@code albedo} profile reproduces the three clients that were hard-wired before clients were
 * configured, and the Albedo branding; without it nothing Albedo-specific is configured.
 */
class AlbedoProfileTest {

    private final PasswordEncoder passwordEncoder =
            PasswordEncoderFactories.createDelegatingPasswordEncoder();

    @Test
    void albedoProfile_reproducesTheFormerlyHardWiredClients() throws IOException {
        StandardEnvironment environment = environment(true, true, Map.of());

        FakeRepository repository = provision(environment);

        assertSameRegistration(
                repository.findByClientId("albedo-client"),
                legacyWebClient(
                        "albedo-client",
                        "albedo-secret",
                        "openid,profile,read,write",
                        "http://127.0.0.1:8080/login/oauth2/code/albedo-client",
                        Duration.ofHours(1),
                        Duration.ofHours(12)),
                "albedo-secret");
        assertSameRegistration(
                repository.findByClientId("albedo-mobile"),
                legacyPublicPkceClient(
                        "albedo-mobile",
                        "read,write",
                        "org.akbo.albedo.novels:/oauth2redirect",
                        Duration.ofHours(1),
                        Duration.ofHours(12)),
                null);
        assertSameRegistration(
                repository.findByClientId("albedo-cli"),
                legacyPublicPkceClient(
                        "albedo-cli",
                        "read,write",
                        "http://127.0.0.1/callback",
                        Duration.ofHours(1),
                        Duration.ofHours(12)),
                null);
        assertThat(repository.saves).isEqualTo(3);
    }

    @Test
    void albedoProfile_keepsTheMeaningOfTheExistingEnvironmentVariables() throws IOException {
        Map<String, Object> env = new HashMap<>();
        env.put("APP_AUTH_CLIENT_ID", "web");
        env.put("APP_AUTH_CLIENT_SECRET", "prod-secret");
        env.put("APP_AUTH_CLIENT_SCOPES", "read");
        env.put("APP_AUTH_CLIENT_REDIRECT_URI", "https://web.example/cb");
        env.put("APP_AUTH_MOBILE_CLIENT_ID", "mobile");
        env.put("APP_AUTH_MOBILE_SCOPES", "read");
        env.put("APP_AUTH_MOBILE_REDIRECT_URIS", "com.example.one:/cb,com.example.two:/cb");
        env.put("APP_AUTH_CLI_CLIENT_ID", "cli");
        env.put("APP_AUTH_CLI_SCOPES", "write");
        env.put("APP_AUTH_CLI_REDIRECT_URIS", "http://[::1]/callback");
        env.put("APP_AUTH_ACCESS_TOKEN_TTL", "PT10M");
        env.put("APP_AUTH_REFRESH_TOKEN_TTL", "PT2H");
        env.put("APP_AUTH_MFA_ISSUER", "Albedo Staging");

        StandardEnvironment environment = environment(true, false, env);
        FakeRepository repository = provision(environment);

        assertSameRegistration(
                repository.findByClientId("web"),
                legacyWebClient(
                        "web",
                        "prod-secret",
                        "read",
                        "https://web.example/cb",
                        Duration.ofMinutes(10),
                        Duration.ofHours(2)),
                "prod-secret");
        assertSameRegistration(
                repository.findByClientId("mobile"),
                legacyPublicPkceClient(
                        "mobile",
                        "read",
                        "com.example.one:/cb,com.example.two:/cb",
                        Duration.ofMinutes(10),
                        Duration.ofHours(2)),
                null);
        assertSameRegistration(
                repository.findByClientId("cli"),
                legacyPublicPkceClient(
                        "cli",
                        "write",
                        "http://[::1]/callback",
                        Duration.ofMinutes(10),
                        Duration.ofHours(2)),
                null);
        assertThat(repository.findByClientId("albedo-client")).isNull();
        assertThat(environment.getProperty("app.auth.mfa.issuer")).isEqualTo("Albedo Staging");
    }

    @Test
    void albedoProfile_withoutDevAndWithoutSecret_failsStartup() throws IOException {
        StandardEnvironment environment = environment(true, false, Map.of());

        assertThatThrownBy(() -> provision(environment))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("app.auth.clients[0]")
                .hasMessageContaining("a confidential client requires a secret");
    }

    @Test
    void albedoProfile_withDev_usesTheDevelopmentSecret_andTheVariableWins() throws IOException {
        String devHash =
                provision(environment(true, true, Map.of()))
                        .findByClientId("albedo-client")
                        .getClientSecret();
        assertThat(passwordEncoder.matches("albedo-secret", devHash)).isTrue();

        String envHash =
                provision(environment(true, true, Map.of("APP_AUTH_CLIENT_SECRET", "from-env")))
                        .findByClientId("albedo-client")
                        .getClientSecret();
        assertThat(passwordEncoder.matches("from-env", envHash)).isTrue();
    }

    @Test
    void albedoProfile_setsTheAlbedoBranding() throws IOException {
        StandardEnvironment environment = environment(true, false, Map.of());

        assertThat(environment.getProperty("app.auth.mfa.issuer")).isEqualTo("Albedo");
        assertThat(environment.getProperty("notification.email.subject"))
                .isEqualTo("Albedo Auth Password Reset");
        assertThat(environment.getProperty("spring.banner.location"))
                .isEqualTo("classpath:albedo-banner.txt");
        assertThat(new ClassPathResource("albedo-banner.txt").exists()).isTrue();
    }

    @Test
    void withoutAlbedoProfile_noClientAndNeutralBranding() throws IOException {
        StandardEnvironment environment = environment(false, false, Map.of());

        assertThat(bind(environment).getClients()).isEmpty();
        assertThat(provision(environment).saves).isZero();
        assertThat(environment.getProperty("app.auth.mfa.issuer")).isEqualTo("eXplosion");
        assertThat(environment.getProperty("notification.email.subject"))
                .isEqualTo("eXplosion password reset");
        assertThat(environment.getProperty("spring.banner.location")).isNull();
        // The neutral eXplosion banner.txt is picked up by Spring Boot's default location
        assertThat(new ClassPathResource("banner.txt").exists()).isTrue();
        assertThat(environment.getProperty("app.auth.client-id")).isNull();
        assertThat(environment.getProperty("app.auth.client-secret")).isNull();
    }

    private FakeRepository provision(final StandardEnvironment environment) {
        FakeRepository repository = new FakeRepository();
        new ConfiguredClientProvisioner(bind(environment), passwordEncoder).provision(repository);
        return repository;
    }

    private static AuthClientsProperties bind(final StandardEnvironment environment) {
        return Binder.get(environment).bindOrCreate("app.auth", AuthClientsProperties.class);
    }

    /** application.properties, then the albedo profile on top, then the given environment. */
    private static StandardEnvironment environment(
            final boolean albedo, final boolean dev, final Map<String, Object> env)
            throws IOException {
        StandardEnvironment environment = new StandardEnvironment();
        MutablePropertySources sources = environment.getPropertySources();
        sources.remove(StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME);
        sources.remove(StandardEnvironment.SYSTEM_PROPERTIES_PROPERTY_SOURCE_NAME);
        sources.addLast(
                new SystemEnvironmentPropertySource(
                        StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME, env));
        if (albedo) {
            sources.addLast(load("application-albedo.properties"));
        }
        if (dev) {
            // Profile order dev,albedo: albedo takes precedence over dev
            sources.addLast(
                    new YamlPropertySourceLoader()
                            .load(
                                    "application-dev.yaml",
                                    new ClassPathResource("application-dev.yaml"))
                            .get(0));
        }
        sources.addLast(load("application.properties"));
        return environment;
    }

    private static PropertySource<?> load(final String name) throws IOException {
        List<PropertySource<?>> loaded =
                new PropertiesPropertySourceLoader().load(name, new ClassPathResource(name));
        return loaded.get(0);
    }

    private void assertSameRegistration(
            final RegisteredClient actual, final RegisteredClient legacy, final String rawSecret) {
        assertThat(actual).isNotNull();
        assertThat(actual.getId()).isEqualTo(legacy.getId());
        assertThat(actual.getClientId()).isEqualTo(legacy.getClientId());
        assertThat(actual.getClientName()).isEqualTo(legacy.getClientName());
        if (rawSecret == null) {
            assertThat(actual.getClientSecret()).isNull();
        } else {
            assertThat(passwordEncoder.matches(rawSecret, actual.getClientSecret())).isTrue();
        }
        assertThat(actual.getClientAuthenticationMethods())
                .isEqualTo(legacy.getClientAuthenticationMethods());
        assertThat(actual.getAuthorizationGrantTypes())
                .isEqualTo(legacy.getAuthorizationGrantTypes());
        assertThat(actual.getRedirectUris()).isEqualTo(legacy.getRedirectUris());
        assertThat(actual.getPostLogoutRedirectUris())
                .isEqualTo(legacy.getPostLogoutRedirectUris());
        assertThat(actual.getScopes()).isEqualTo(legacy.getScopes());
        assertThat(actual.getTokenSettings()).isEqualTo(legacy.getTokenSettings());
        // Same settings apart from the audiences, which name the client itself: the same aud the
        // framework gave tokens of the legacy registration
        Map<String, Object> settings = new HashMap<>(actual.getClientSettings().getSettings());
        assertThat(settings.remove(ClientAudiences.SETTING)).isEqualTo(legacy.getClientId());
        // and the subject type, which keeps the username as sub, as the legacy registration did
        assertThat(settings.remove(ClientSubjects.SETTING)).isEqualTo("username");
        assertThat(ClientSubjects.of(actual)).isEqualTo(SubjectType.USERNAME);
        assertThat(ClientSubjects.of(legacy)).isEqualTo(SubjectType.USERNAME);
        assertThat(settings).isEqualTo(legacy.getClientSettings().getSettings());
        assertThat(ClientAudiences.of(actual)).containsExactly(legacy.getClientId());
        assertThat(ClientAudiences.of(legacy)).containsExactly(legacy.getClientId());
    }

    // The registrations below are copied from the code that registered the Albedo clients before
    // they were configured, and serve as the reference.

    @SuppressWarnings("deprecation")
    private RegisteredClient legacyWebClient(
            final String clientId,
            final String clientSecret,
            final String scopes,
            final String redirectUri,
            final Duration accessTokenTtl,
            final Duration refreshTokenTtl) {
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
                        .tokenSettings(
                                TokenSettings.builder()
                                        .accessTokenTimeToLive(accessTokenTtl)
                                        .refreshTokenTimeToLive(refreshTokenTtl)
                                        .reuseRefreshTokens(true)
                                        .build())
                        .clientSettings(
                                ClientSettings.builder()
                                        .requireAuthorizationConsent(false)
                                        .requireProofKey(false)
                                        .build())
                        .redirectUri(redirectUri);
        for (final String scope : scopes.split(",")) {
            final String trimmed = scope.trim();
            if (!trimmed.isEmpty()) {
                clientBuilder.scope(trimmed);
            }
        }
        return clientBuilder.build();
    }

    private static RegisteredClient legacyPublicPkceClient(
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
}

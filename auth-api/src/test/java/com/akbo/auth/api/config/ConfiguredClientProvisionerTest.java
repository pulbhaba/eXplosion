package com.akbo.auth.api.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import com.akbo.auth.api.config.AuthClientsProperties.Client;
import com.akbo.auth.api.config.AuthClientsProperties.ClientType;
import com.akbo.auth.api.oauth.ClientAudiences;
import com.akbo.auth.api.oauth.ClientSubjects;
import com.akbo.auth.api.oauth.ClientSubjects.SubjectType;
import com.akbo.auth.api.security.PasswordHashing;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.MapConfigurationPropertySource;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

class ConfiguredClientProvisionerTest {

    private final PasswordEncoder passwordEncoder =
            PasswordEncoderFactories.createDelegatingPasswordEncoder();

    @Test
    void binding_readsEveryClientKeyAndTheGlobalLifetimes() {
        Map<String, String> source = new HashMap<>();
        source.put("app.auth.access-token-ttl", "PT30M");
        source.put("app.auth.refresh-token-ttl", "P1D");
        source.put("app.auth.clients[0].client-id", "web");
        source.put("app.auth.clients[0].type", "confidential");
        source.put("app.auth.clients[0].secret", "s3cret");
        source.put("app.auth.clients[0].grant-types", "authorization_code, refresh_token");
        source.put(
                "app.auth.clients[0].redirect-uris", "https://a.example/cb,https://b.example/cb");
        source.put("app.auth.clients[0].post-logout-redirect-uris", "https://a.example/bye");
        source.put("app.auth.clients[0].scopes", "read,write");
        source.put("app.auth.clients[0].audiences", "api-one,api-two");
        source.put("app.auth.clients[0].subject-type", "username");
        source.put("app.auth.clients[0].require-pkce", "true");
        source.put("app.auth.clients[0].require-consent", "true");
        source.put("app.auth.clients[0].access-token-ttl", "PT5M");
        source.put("app.auth.clients[0].refresh-token-ttl", "PT6H");
        source.put("app.auth.clients[1].client-id", "app");
        source.put("app.auth.clients[1].type", "public");

        AuthClientsProperties properties = bind(source);

        assertThat(properties.getAccessTokenTtl()).isEqualTo(Duration.ofMinutes(30));
        assertThat(properties.getRefreshTokenTtl()).isEqualTo(Duration.ofDays(1));
        assertThat(properties.getClients()).hasSize(2);
        Client web = properties.getClients().get(0);
        assertThat(web.getClientId()).isEqualTo("web");
        assertThat(web.getType()).isEqualTo(ClientType.CONFIDENTIAL);
        assertThat(web.getSecret()).isEqualTo("s3cret");
        assertThat(web.getGrantTypes()).containsExactly("authorization_code", "refresh_token");
        assertThat(web.getRedirectUris())
                .containsExactly("https://a.example/cb", "https://b.example/cb");
        assertThat(web.getPostLogoutRedirectUris()).containsExactly("https://a.example/bye");
        assertThat(web.getScopes()).containsExactly("read", "write");
        assertThat(web.getAudiences()).containsExactly("api-one", "api-two");
        assertThat(web.getSubjectType()).isEqualTo(SubjectType.USERNAME);
        assertThat(web.getRequirePkce()).isTrue();
        assertThat(web.isRequireConsent()).isTrue();
        assertThat(web.getAccessTokenTtl()).isEqualTo(Duration.ofMinutes(5));
        assertThat(web.getRefreshTokenTtl()).isEqualTo(Duration.ofHours(6));
        Client app = properties.getClients().get(1);
        assertThat(app.getType()).isEqualTo(ClientType.PUBLIC);
        assertThat(app.getRequirePkce()).isNull();
        assertThat(app.getAccessTokenTtl()).isNull();
        assertThat(app.getSubjectType()).isEqualTo(SubjectType.OPAQUE);
    }

    @Test
    void binding_withoutClients_isEmpty() {
        assertThat(bind(Map.of()).getClients()).isEmpty();
    }

    @Test
    void provision_createsMissingClientsWithTheClientIdAsRegistrationId() {
        AuthClientsProperties properties = properties(confidential("web"), publicClient("app"));
        FakeRepository repository = new FakeRepository();

        new ConfiguredClientProvisioner(properties, passwordEncoder).provision(repository);

        RegisteredClient web = repository.findByClientId("web");
        assertThat(web.getId()).isEqualTo("web");
        assertThat(passwordEncoder.matches("web-secret", web.getClientSecret())).isTrue();
        assertThat(web.getClientAuthenticationMethods())
                .containsExactlyInAnyOrder(
                        ClientAuthenticationMethod.CLIENT_SECRET_BASIC,
                        ClientAuthenticationMethod.CLIENT_SECRET_POST);
        assertThat(web.getAuthorizationGrantTypes())
                .containsExactlyInAnyOrder(
                        AuthorizationGrantType.CLIENT_CREDENTIALS,
                        new AuthorizationGrantType("password"));
        assertThat(web.getTokenSettings().isReuseRefreshTokens()).isTrue();
        assertThat(web.getTokenSettings().getAccessTokenTimeToLive())
                .isEqualTo(Duration.ofHours(1));
        assertThat(web.getTokenSettings().getRefreshTokenTimeToLive())
                .isEqualTo(Duration.ofHours(12));
        assertThat(web.getClientSettings().isRequireProofKey()).isFalse();
        assertThat(web.getClientSettings().isRequireAuthorizationConsent()).isFalse();

        RegisteredClient app = repository.findByClientId("app");
        assertThat(app.getId()).isEqualTo("app");
        assertThat(app.getClientSecret()).isNull();
        assertThat(app.getClientAuthenticationMethods())
                .containsExactly(ClientAuthenticationMethod.NONE);
        assertThat(app.getTokenSettings().isReuseRefreshTokens()).isFalse();
        assertThat(app.getClientSettings().isRequireProofKey()).isTrue();
        assertThat(app.getRedirectUris()).containsExactly("com.example.app:/cb");
        assertThat(app.getPostLogoutRedirectUris()).containsExactly("com.example.app:/bye");
    }

    @Test
    void provision_appliesPerClientLifetimesAndConsent() {
        Client web = confidential("web");
        web.setAccessTokenTtl(Duration.ofMinutes(5));
        web.setRefreshTokenTtl(Duration.ofDays(2));
        web.setRequireConsent(true);
        FakeRepository repository = new FakeRepository();

        new ConfiguredClientProvisioner(properties(web), passwordEncoder).provision(repository);

        RegisteredClient saved = repository.findByClientId("web");
        assertThat(saved.getTokenSettings().getAccessTokenTimeToLive())
                .isEqualTo(Duration.ofMinutes(5));
        assertThat(saved.getTokenSettings().getRefreshTokenTimeToLive())
                .isEqualTo(Duration.ofDays(2));
        assertThat(saved.getClientSettings().isRequireAuthorizationConsent()).isTrue();
    }

    @Test
    void provision_storesConfiguredAudiences_andDefaultsToTheClientId() {
        Client web = confidential("web");
        web.setAudiences(List.of("novels-api", " reports-api ", ""));
        FakeRepository repository = new FakeRepository();

        new ConfiguredClientProvisioner(properties(web, publicClient("app")), passwordEncoder)
                .provision(repository);

        assertThat(ClientAudiences.of(repository.findByClientId("web")))
                .containsExactly("novels-api", "reports-api");
        assertThat(repository.findByClientId("app").getClientSettings().getSettings())
                .doesNotContainKey(ClientAudiences.SETTING);
        assertThat(ClientAudiences.of(repository.findByClientId("app"))).containsExactly("app");
    }

    @Test
    void provision_storesTheSubjectType_opaqueByDefault() {
        Client web = confidential("web");
        web.setSubjectType(SubjectType.USERNAME);
        FakeRepository repository = new FakeRepository();

        new ConfiguredClientProvisioner(properties(web, publicClient("app")), passwordEncoder)
                .provision(repository);

        RegisteredClient savedWeb = repository.findByClientId("web");
        RegisteredClient savedApp = repository.findByClientId("app");
        assertThat(savedWeb.getClientSettings().<String>getSetting(ClientSubjects.SETTING))
                .isEqualTo("username");
        assertThat(ClientSubjects.of(savedWeb)).isEqualTo(SubjectType.USERNAME);
        assertThat(savedApp.getClientSettings().<String>getSetting(ClientSubjects.SETTING))
                .isEqualTo("opaque");
        assertThat(ClientSubjects.of(savedApp)).isEqualTo(SubjectType.OPAQUE);
        assertThat(ClientSubjects.subject(savedWeb, "ada", () -> "opaque-id")).isEqualTo("ada");
        assertThat(ClientSubjects.subject(savedApp, "ada", () -> "opaque-id"))
                .isEqualTo("opaque-id");
    }

    @Test
    void registrationWithoutSubjectType_keepsTheUsernameSubject() {
        RegisteredClient legacy =
                RegisteredClient.withId("legacy")
                        .clientId("legacy")
                        .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
                        .build();

        assertThat(ClientSubjects.of(legacy)).isEqualTo(SubjectType.USERNAME);
        assertThat(ClientSubjects.subject(legacy, "ada", () -> "opaque-id")).isEqualTo("ada");
    }

    @Test
    void provision_updatesAnExistingRegistrationInPlace() {
        Instant issuedAt = Instant.parse("2025-01-01T00:00:00Z");
        String storedHash = passwordEncoder.encode("web-secret");
        RegisteredClient existing =
                RegisteredClient.withId("legacy-registration-id")
                        .clientId("web")
                        .clientIdIssuedAt(issuedAt)
                        .clientSecret(storedHash)
                        .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                        .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
                        .scope("read")
                        .tokenSettings(TokenSettings.builder().build())
                        .clientSettings(ClientSettings.builder().build())
                        .build();
        FakeRepository repository = new FakeRepository();
        repository.save(existing);
        Client web = confidential("web");
        web.setScopes(List.of("read", "write"));
        web.setAudiences(List.of("novels-api"));

        new ConfiguredClientProvisioner(properties(web), passwordEncoder).provision(repository);

        RegisteredClient updated = repository.findByClientId("web");
        assertThat(repository.saves).isEqualTo(2);
        assertThat(updated.getId()).isEqualTo("legacy-registration-id");
        assertThat(updated.getClientIdIssuedAt()).isEqualTo(issuedAt);
        assertThat(updated.getClientSecret()).isEqualTo(storedHash);
        assertThat(updated.getScopes()).containsExactlyInAnyOrder("read", "write");
        assertThat(updated.getAuthorizationGrantTypes())
                .contains(new AuthorizationGrantType("password"));
        assertThat(ClientAudiences.of(updated)).containsExactly("novels-api");
    }

    @Test
    void provision_rehashesAChangedSecret() {
        FakeRepository repository = new FakeRepository();
        new ConfiguredClientProvisioner(properties(confidential("web")), passwordEncoder)
                .provision(repository);
        Client changed = confidential("web");
        changed.setSecret("rotated-secret");

        new ConfiguredClientProvisioner(properties(changed), passwordEncoder).provision(repository);

        String hash = repository.findByClientId("web").getClientSecret();
        assertThat(passwordEncoder.matches("rotated-secret", hash)).isTrue();
        assertThat(passwordEncoder.matches("web-secret", hash)).isFalse();
    }

    @Test
    void provision_isIdempotentForUnchangedConfiguration() {
        AuthClientsProperties properties = properties(confidential("web"), publicClient("app"));
        FakeRepository repository = new FakeRepository();
        ConfiguredClientProvisioner provisioner =
                new ConfiguredClientProvisioner(properties, passwordEncoder);

        provisioner.provision(repository);
        provisioner.provision(repository);

        assertThat(repository.saves).isEqualTo(2);
    }

    @Test
    void provision_keepsAnOlderMatchingSecretHashWithTheConfiguredEncoder() {
        // A bcrypt hash written before Argon2id became the default: the configured encoder still
        // verifies it, so startup keeps it instead of rehashing on every restart. The
        // Authorization Server re-encodes it on the client's next successful authentication.
        PasswordEncoder configured = PasswordHashing.encoder(new PasswordHashingProperties());
        String bcryptHash = "{bcrypt}" + new BCryptPasswordEncoder(10).encode("web-secret");
        FakeRepository repository = new FakeRepository();
        repository.save(
                RegisteredClient.from(
                                new ConfiguredClientProvisioner(
                                                properties(confidential("web")), passwordEncoder)
                                        .toRegisteredClient(confidential("web"), null))
                        .clientSecret(bcryptHash)
                        .build());
        ConfiguredClientProvisioner provisioner =
                new ConfiguredClientProvisioner(properties(confidential("web")), configured);

        provisioner.provision(repository);
        provisioner.provision(repository);

        assertThat(repository.saves).isEqualTo(1);
        assertThat(repository.findByClientId("web").getClientSecret()).isEqualTo(bcryptHash);
    }

    @Test
    void provision_hashesNewSecretsWithTheConfiguredAlgorithm() {
        PasswordEncoder configured = PasswordHashing.encoder(new PasswordHashingProperties());
        FakeRepository repository = new FakeRepository();

        new ConfiguredClientProvisioner(properties(confidential("web")), configured)
                .provision(repository);

        String hash = repository.findByClientId("web").getClientSecret();
        assertThat(hash).startsWith("{argon2}$argon2id$");
        assertThat(configured.matches("web-secret", hash)).isTrue();
    }

    @Test
    void provision_leavesRegistrationsThatAreNotConfigured() {
        RegisteredClient other =
                RegisteredClient.withId("other")
                        .clientId("other")
                        .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
                        .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                        .build();
        FakeRepository repository = new FakeRepository();
        repository.save(other);

        new ConfiguredClientProvisioner(properties(), passwordEncoder).provision(repository);

        assertThat(repository.findByClientId("other")).isEqualTo(other);
        assertThat(repository.saves).isEqualTo(1);
    }

    @Test
    void provision_rejectsInvalidConfiguration() {
        Client noSecret = confidential("web");
        noSecret.setSecret(" ");
        assertInvalid(noSecret, "requires a secret");

        Client publicWithSecret = publicClient("app");
        publicWithSecret.setSecret("x");
        assertInvalid(publicWithSecret, "has no secret");

        Client publicPassword = publicClient("app");
        publicPassword.setGrantTypes(List.of("authorization_code", "password"));
        assertInvalid(publicPassword, "cannot use the password grant");

        Client publicWithoutPkce = publicClient("app");
        publicWithoutPkce.setRequirePkce(false);
        assertInvalid(publicWithoutPkce, "must require PKCE");

        Client unknownGrant = confidential("web");
        unknownGrant.setGrantTypes(List.of("implicit"));
        assertInvalid(unknownGrant, "unsupported grant type 'implicit'");

        Client noRedirect = confidential("web");
        noRedirect.setGrantTypes(List.of("authorization_code"));
        assertInvalid(noRedirect, "requires at least one redirect-uris");

        Client noId = confidential(" ");
        assertInvalid(noId, "client-id is required");

        Client noSubjectType = confidential("web");
        noSubjectType.setSubjectType(null);
        assertInvalid(noSubjectType, "subject-type is required");

        Client zeroTtl = confidential("web");
        zeroTtl.setAccessTokenTtl(Duration.ZERO);
        assertInvalid(zeroTtl, "access-token-ttl must be positive");

        assertThatThrownBy(
                        () ->
                                new ConfiguredClientProvisioner(
                                                properties(
                                                        confidential("web"), confidential("web")),
                                                passwordEncoder)
                                        .provision(new FakeRepository()))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("app.auth.clients[1]")
                .hasMessageContaining("configured twice");
    }

    private void assertInvalid(final Client client, final String message) {
        assertThatThrownBy(
                        () ->
                                new ConfiguredClientProvisioner(properties(client), passwordEncoder)
                                        .provision(new FakeRepository()))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("app.auth.clients[0]")
                .hasMessageContaining(message);
    }

    private static AuthClientsProperties bind(final Map<String, String> source) {
        return new Binder(new MapConfigurationPropertySource(source))
                .bindOrCreate("app.auth", AuthClientsProperties.class);
    }

    private static AuthClientsProperties properties(final Client... clients) {
        AuthClientsProperties properties = new AuthClientsProperties();
        properties.setClients(new ArrayList<>(List.of(clients)));
        return properties;
    }

    private static Client confidential(final String clientId) {
        Client client = new Client();
        client.setClientId(clientId);
        client.setType(ClientType.CONFIDENTIAL);
        client.setSecret(clientId + "-secret");
        client.setGrantTypes(List.of("client_credentials", "password"));
        client.setScopes(List.of("read"));
        return client;
    }

    private static Client publicClient(final String clientId) {
        Client client = new Client();
        client.setClientId(clientId);
        client.setType(ClientType.PUBLIC);
        client.setGrantTypes(List.of("authorization_code", "refresh_token"));
        client.setRedirectUris(List.of("com.example.app:/cb"));
        client.setPostLogoutRedirectUris(List.of("com.example.app:/bye"));
        client.setScopes(List.of("read"));
        return client;
    }

    /** Keyed by registration id, like the JDBC repository. */
    static final class FakeRepository implements RegisteredClientRepository {
        private final Map<String, RegisteredClient> clients = new HashMap<>();
        int saves;

        @Override
        public void save(final RegisteredClient registeredClient) {
            saves++;
            clients.put(registeredClient.getId(), registeredClient);
        }

        @Override
        public RegisteredClient findById(final String id) {
            return clients.get(id);
        }

        @Override
        public RegisteredClient findByClientId(final String clientId) {
            return clients.values().stream()
                    .filter(client -> client.getClientId().equals(clientId))
                    .findFirst()
                    .orElse(null);
        }
    }
}

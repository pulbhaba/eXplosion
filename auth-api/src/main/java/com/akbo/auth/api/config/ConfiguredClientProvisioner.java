package com.akbo.auth.api.config;

import com.akbo.auth.api.config.AuthClientsProperties.Client;
import com.akbo.auth.api.config.AuthClientsProperties.ClientType;
import com.akbo.auth.api.oauth.ClientAudiences;
import com.akbo.auth.api.oauth.ClientSubjects;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;

import java.time.Duration;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * Creates and updates the registered clients from {@link AuthClientsProperties} at startup.
 *
 * <p>A configured client that is missing is created with its client id as registration id. One that
 * exists is updated in place: it keeps its registration id and issue time, and keeps its stored
 * secret hash while the configured secret still matches it. Registrations that are not configured
 * are left untouched. Invalid configuration fails startup.
 *
 * <p>Every configured client stores its subject type ({@code opaque} unless configured otherwise),
 * so a configured client never falls back to the username subject of a registration without one.
 *
 * <p>Confidential clients authenticate with {@code client_secret_basic} or {@code
 * client_secret_post} and reuse refresh tokens. Public clients authenticate with {@code none} and
 * their refresh tokens rotate on every use.
 */
public final class ConfiguredClientProvisioner {

    private static final Logger LOG = LoggerFactory.getLogger(ConfiguredClientProvisioner.class);

    private static final Set<String> GRANT_TYPES =
            Set.of("authorization_code", "refresh_token", "client_credentials", "password");

    private static final Set<String> PUBLIC_GRANT_TYPES =
            Set.of("authorization_code", "refresh_token");

    private final AuthClientsProperties properties;
    private final PasswordEncoder passwordEncoder;

    public ConfiguredClientProvisioner(
            final AuthClientsProperties properties, final PasswordEncoder passwordEncoder) {
        this.properties = properties;
        this.passwordEncoder = passwordEncoder;
    }

    /** Creates the missing configured clients and updates the existing ones. */
    public void provision(final RegisteredClientRepository repository) {
        validate(properties.getClients());
        for (final Client client : properties.getClients()) {
            final RegisteredClient existing = repository.findByClientId(client.getClientId());
            final RegisteredClient registeredClient = toRegisteredClient(client, existing);
            if (existing == null) {
                repository.save(registeredClient);
                LOG.info("Registered OAuth client '{}'", client.getClientId());
            } else if (!registeredClient.equals(existing)) {
                repository.save(registeredClient);
                LOG.info("Updated OAuth client '{}' from configuration", client.getClientId());
            }
        }
    }

    /** The registration for a configured client, based on its existing registration if any. */
    RegisteredClient toRegisteredClient(final Client client, final RegisteredClient existing) {
        final boolean isPublic = client.getType() == ClientType.PUBLIC;
        final RegisteredClient.Builder builder =
                RegisteredClient.withId(existing != null ? existing.getId() : client.getClientId())
                        .clientId(client.getClientId());
        if (existing != null) {
            builder.clientIdIssuedAt(existing.getClientIdIssuedAt());
        }

        if (isPublic) {
            builder.clientAuthenticationMethod(ClientAuthenticationMethod.NONE);
        } else {
            builder.clientSecret(secretHash(client.getSecret(), existing))
                    .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                    .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_POST);
        }

        for (final String grantType : trimmed(client.getGrantTypes())) {
            builder.authorizationGrantType(new AuthorizationGrantType(grantType));
        }
        trimmed(client.getRedirectUris()).forEach(builder::redirectUri);
        trimmed(client.getPostLogoutRedirectUris()).forEach(builder::postLogoutRedirectUri);
        trimmed(client.getScopes()).forEach(builder::scope);

        final Duration accessTokenTtl =
                Objects.requireNonNullElse(
                        client.getAccessTokenTtl(), properties.getAccessTokenTtl());
        final Duration refreshTokenTtl =
                Objects.requireNonNullElse(
                        client.getRefreshTokenTtl(), properties.getRefreshTokenTtl());
        builder.tokenSettings(
                TokenSettings.builder()
                        .accessTokenTimeToLive(accessTokenTtl)
                        .refreshTokenTimeToLive(refreshTokenTtl)
                        .reuseRefreshTokens(!isPublic)
                        .build());

        final boolean requirePkce = Objects.requireNonNullElse(client.getRequirePkce(), isPublic);
        final ClientSettings.Builder settings =
                ClientSettings.builder()
                        .requireAuthorizationConsent(client.isRequireConsent())
                        .requireProofKey(requirePkce);
        ClientAudiences.apply(settings, trimmed(client.getAudiences()));
        ClientSubjects.apply(settings, client.getSubjectType());
        builder.clientSettings(settings.build());
        return builder.build();
    }

    /** Keeps the stored hash while it matches the configured secret, so restarts do not rehash. */
    private String secretHash(final String secret, final RegisteredClient existing) {
        if (existing != null && existing.getClientSecret() != null) {
            try {
                if (passwordEncoder.matches(secret, existing.getClientSecret())) {
                    return existing.getClientSecret();
                }
            } catch (IllegalArgumentException unknownEncoding) {
                // stored in a format the encoder cannot read: replace it below
            }
        }
        return passwordEncoder.encode(secret);
    }

    private static void validate(final List<Client> clients) {
        final Set<String> clientIds = new HashSet<>();
        for (int i = 0; i < clients.size(); i++) {
            final Client client = clients.get(i);
            final String name = "app.auth.clients[" + i + "]";
            if (isBlank(client.getClientId())) {
                throw invalid(name, "client-id is required");
            }
            if (!clientIds.add(client.getClientId())) {
                throw invalid(name, "client-id '" + client.getClientId() + "' is configured twice");
            }
            if (client.getType() == null) {
                throw invalid(name, "type is required (confidential or public)");
            }
            if (client.getSubjectType() == null) {
                throw invalid(name, "subject-type is required (opaque or username)");
            }
            final List<String> grantTypes = trimmed(client.getGrantTypes());
            if (grantTypes.isEmpty()) {
                throw invalid(name, "grant-types is required");
            }
            for (final String grantType : grantTypes) {
                if (!GRANT_TYPES.contains(grantType)) {
                    throw invalid(name, "unsupported grant type '" + grantType + "'");
                }
            }
            if (grantTypes.contains("authorization_code")
                    && trimmed(client.getRedirectUris()).isEmpty()) {
                throw invalid(name, "authorization_code requires at least one redirect-uris entry");
            }
            if (client.getType() == ClientType.PUBLIC) {
                if (!isBlank(client.getSecret())) {
                    throw invalid(name, "a public client has no secret");
                }
                for (final String grantType : grantTypes) {
                    if (!PUBLIC_GRANT_TYPES.contains(grantType)) {
                        throw invalid(
                                name, "a public client cannot use the " + grantType + " grant");
                    }
                }
                if (Boolean.FALSE.equals(client.getRequirePkce())) {
                    throw invalid(name, "a public client must require PKCE");
                }
            } else if (isBlank(client.getSecret())) {
                throw invalid(name, "a confidential client requires a secret");
            }
            validateTtl(name, "access-token-ttl", client.getAccessTokenTtl());
            validateTtl(name, "refresh-token-ttl", client.getRefreshTokenTtl());
        }
    }

    private static void validateTtl(final String name, final String key, final Duration ttl) {
        if (ttl != null && (ttl.isZero() || ttl.isNegative())) {
            throw invalid(name, key + " must be positive");
        }
    }

    private static IllegalStateException invalid(final String name, final String message) {
        return new IllegalStateException("Invalid OAuth client " + name + ": " + message);
    }

    private static List<String> trimmed(final List<String> values) {
        if (values == null) {
            return List.of();
        }
        return values.stream()
                .filter(Objects::nonNull)
                .map(String::trim)
                .filter(value -> !value.isEmpty())
                .distinct()
                .toList();
    }

    private static boolean isBlank(final String value) {
        return value == null || value.isBlank();
    }
}

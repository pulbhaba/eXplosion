package com.akbo.auth.api.config;

import com.akbo.auth.api.config.AuthClientsProperties.Client;
import com.akbo.auth.api.config.AuthClientsProperties.ClientType;
import com.akbo.auth.api.mfa.MfaConfiguration;
import org.springframework.beans.factory.config.BeanFactoryPostProcessor;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.core.env.Environment;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Refuses to start in production with a development fallback.
 *
 * <p>The check runs when the {@code prod} profile is active (see {@link
 * ProductionReadinessConfiguration}). The {@code prod} profile is the one an operator sets on
 * purpose to mark a real deployment, so a deployment that sets no profile at all (a container
 * started for a quick trial) is not blocked. As a bean factory post-processor it runs before any
 * other bean is created, so it reports every failed setting at once instead of the first one that a
 * bean such as the JWT key loader happens to hit. The checks inside those beans stay as a second
 * line of defence.
 *
 * <p>Every failed setting is listed by property name and environment variable. A secret value is
 * never printed.
 */
public final class ProductionReadinessCheck implements BeanFactoryPostProcessor {

    /** Shortest client secret accepted in production, in characters. */
    public static final int MIN_CLIENT_SECRET_LENGTH = 16;

    /** Default password-reset secret and salt of application.properties, and the dev profile's. */
    private static final Set<String> DEV_RESET_VALUES =
            Set.of(
                    "enc-secret",
                    "enc-salt",
                    "password",
                    "ABCDEFGHIJKLMOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz");

    /** Datasource password of application.properties and application-dev.yaml. */
    private static final Set<String> DEV_DATASOURCE_PASSWORDS = Set.of("test_pass");

    /** Client secrets known from the repository, tests and documentation. */
    private static final Set<String> DEV_CLIENT_SECRETS =
            Set.of("albedo-secret", "test-secret", "secret", "password", "changeme");

    private final Environment environment;

    public ProductionReadinessCheck(final Environment environment) {
        this.environment = environment;
    }

    @Override
    public void postProcessBeanFactory(final ConfigurableListableBeanFactory beanFactory) {
        final List<String> failures = failures();
        if (!failures.isEmpty()) {
            throw new IllegalStateException(message(failures));
        }
    }

    /** The startup failure message for {@code failures}. */
    static String message(final List<String> failures) {
        final StringBuilder text =
                new StringBuilder("Refusing to start: the prod profile is active but ")
                        .append(failures.size())
                        .append(failures.size() == 1 ? " setting is" : " settings are")
                        .append(" missing or still a development fallback. Fix every item below")
                        .append(" (values are never printed):");
        for (final String failure : failures) {
            text.append("\n  - ").append(failure);
        }
        return text.toString();
    }

    /** Every failed rule, one entry each; empty when the configuration is fit for production. */
    List<String> failures() {
        final Binder binder = Binder.get(environment);
        final List<String> failures = new ArrayList<>();
        checkJwtKey(binder, failures);
        checkMfaKey(binder, failures);
        checkResetTokenSecret(binder, failures);
        checkDatasourcePassword(binder, failures);
        final List<String> origins = origins(binder);
        checkCors(binder, origins, failures);
        checkClients(binder, failures);
        return failures;
    }

    private static void checkJwtKey(final Binder binder, final List<String> failures) {
        final boolean configured =
                hasText(string(binder, "app.auth.jwt.rsa-private-key"))
                        || hasText(string(binder, "app.auth.jwt.rsa-private-key-file"));
        if (!configured) {
            failures.add(
                    "app.auth.jwt.rsa-private-key-file (AUTH_JWT_RSA_PRIVATE_KEY_FILE) or"
                            + " app.auth.jwt.rsa-private-key (AUTH_JWT_RSA_PRIVATE_KEY): no JWT"
                            + " signing key is configured; set a PKCS#8 RSA private key");
        }
        if (binder.bind("app.auth.jwt.generate-if-missing", Boolean.class).orElse(false)) {
            failures.add(
                    "app.auth.jwt.generate-if-missing (AUTH_JWT_GENERATE_IF_MISSING): must be"
                            + " false; a generated signing key is a development fallback");
        }
    }

    private static void checkMfaKey(final Binder binder, final List<String> failures) {
        final String key = string(binder, "app.auth.mfa.encryption-key");
        final String name = "app.auth.mfa.encryption-key (APP_AUTH_MFA_ENCRYPTION_KEY)";
        if (!hasText(key)) {
            failures.add(name + ": not set; use the Base64 encoding of 32 random bytes");
        } else if (MfaConfiguration.isDevelopmentKey(key)) {
            failures.add(name + ": is the publicly known development key; generate a new key");
        }
    }

    private static void checkResetTokenSecret(final Binder binder, final List<String> failures) {
        checkNotDevelopment(
                binder,
                "spring.security.client.secret (ENCRYPT_SECRET)",
                "spring.security.client.secret",
                "the password-reset token secret",
                failures);
        checkNotDevelopment(
                binder,
                "spring.security.client.salt (ENCRYPT_SALT)",
                "spring.security.client.salt",
                "the password-reset token salt",
                failures);
    }

    private static void checkNotDevelopment(
            final Binder binder,
            final String name,
            final String property,
            final String what,
            final List<String> failures) {
        final String value = string(binder, property);
        if (!hasText(value)) {
            failures.add(name + ": not set; set " + what + " to a random value");
        } else if (DEV_RESET_VALUES.contains(value)) {
            failures.add(name + ": is the default development value of " + what);
        }
    }

    private static void checkDatasourcePassword(final Binder binder, final List<String> failures) {
        final String password = string(binder, "spring.datasource.password");
        if (password != null && DEV_DATASOURCE_PASSWORDS.contains(password)) {
            failures.add(
                    "spring.datasource.password (SPRING_DATASOURCE_PASSWORD): is the default"
                            + " development database password");
        }
    }

    private static List<String> origins(final Binder binder) {
        return binder
                .bind("app.auth.cors.allowed-origins", Bindable.listOf(String.class))
                .orElse(List.of())
                .stream()
                .map(String::trim)
                .filter(origin -> !origin.isEmpty())
                .toList();
    }

    private static void checkCors(
            final Binder binder, final List<String> origins, final List<String> failures) {
        if (origins.contains(CorsProperties.WILDCARD)) {
            failures.add(CorsAllowlistConfiguration.WILDCARD_IN_PRODUCTION);
        }
        if (origins.isEmpty()) {
            final String browserClient = browserClient(clients(binder));
            if (browserClient != null) {
                failures.add(
                        "app.auth.cors.allowed-origins (APP_AUTH_CORS_ALLOWED_ORIGINS): empty, but"
                                + " client '"
                                + browserClient
                                + "' is a browser client (a public client with an http or https"
                                + " redirect URI); list the origins of its pages");
            }
        }
    }

    private static void checkClients(final Binder binder, final List<String> failures) {
        final Set<String> known = new java.util.HashSet<>(DEV_CLIENT_SECRETS);
        final String albedoDev = string(binder, "app.auth.albedo.dev-client-secret");
        if (hasText(albedoDev)) {
            known.add(albedoDev);
        }
        final List<Client> clients = clients(binder);
        for (int i = 0; i < clients.size(); i++) {
            final Client client = clients.get(i);
            final String secret = client.getSecret();
            if (client.getType() == ClientType.PUBLIC || !hasText(secret)) {
                continue;
            }
            final String name =
                    "app.auth.clients[" + i + "].secret (client '" + client.getClientId() + "')";
            if (known.contains(secret)) {
                failures.add(name + ": is a known development client secret");
            } else if (secret.length() < MIN_CLIENT_SECRET_LENGTH) {
                failures.add(
                        name + ": is shorter than " + MIN_CLIENT_SECRET_LENGTH + " characters");
            }
        }
    }

    private static List<Client> clients(final Binder binder) {
        return binder.bind("app.auth.clients", Bindable.listOf(Client.class)).orElse(List.of());
    }

    /**
     * The id of the first browser client, or null. A browser client is a public client with at
     * least one http(s) redirect URI. A custom-scheme redirect (a mobile app) does not count, and
     * neither does a loopback redirect (127.0.0.1, ::1, localhost), which is how a command-line
     * tool receives the code (RFC 8252) and is not served from a web origin.
     */
    static String browserClient(final List<Client> clients) {
        for (final Client client : clients) {
            if (client.getType() != ClientType.PUBLIC) {
                continue;
            }
            for (final String uri : client.getRedirectUris()) {
                if (isWebRedirect(uri)) {
                    return client.getClientId();
                }
            }
        }
        return null;
    }

    private static boolean isWebRedirect(final String redirectUri) {
        try {
            final URI uri = URI.create(redirectUri.trim());
            final String scheme =
                    uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
            if (!scheme.equals("http") && !scheme.equals("https")) {
                return false;
            }
            final String host = uri.getHost() == null ? "" : uri.getHost().toLowerCase(Locale.ROOT);
            return !(host.equals("localhost") || host.equals("127.0.0.1") || host.equals("[::1]"));
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static String string(final Binder binder, final String property) {
        return binder.bind(property, String.class).orElse(null);
    }

    private static boolean hasText(final String value) {
        return value != null && !value.isBlank();
    }
}

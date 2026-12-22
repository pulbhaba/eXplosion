package com.akbo.auth.api.config;

import static org.assertj.core.api.Assertions.assertThat;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.mock.env.MockEnvironment;

import java.util.Base64;
import java.util.List;

/** The production startup check: each rule alone, all rules together, and a valid setup. */
class ProductionReadinessCheckTest {

    private static final String MFA_KEY = Base64.getEncoder().encodeToString(new byte[32]);
    private static final String DEV_MFA_KEY =
            Base64.getEncoder()
                    .encodeToString(
                            "dev-only-mfa-key-do-not-use-prod"
                                    .getBytes(java.nio.charset.StandardCharsets.US_ASCII));
    private static final String SECRET = "a-long-random-client-secret-value";

    private final ApplicationContextRunner runner =
            new ApplicationContextRunner()
                    .withUserConfiguration(
                            ProductionReadinessConfiguration.class,
                            CorsAllowlistConfiguration.class)
                    .withInitializer(context -> context.getEnvironment().setActiveProfiles("prod"));

    /** A production configuration that passes every rule. */
    private static MockEnvironment valid() {
        return new MockEnvironment()
                .withProperty("app.auth.jwt.rsa-private-key-file", "/run/secrets/jwt.pem")
                .withProperty("app.auth.jwt.generate-if-missing", "false")
                .withProperty("app.auth.mfa.encryption-key", MFA_KEY)
                .withProperty("spring.security.client.secret", "random-reset-secret-1")
                .withProperty("spring.security.client.salt", "random-reset-salt-1")
                .withProperty("spring.datasource.password", "strong-database-password")
                .withProperty("app.auth.cors.allowed-origins", "https://app.example.test")
                .withProperty("app.auth.clients[0].client-id", "web")
                .withProperty("app.auth.clients[0].type", "confidential")
                .withProperty("app.auth.clients[0].secret", SECRET)
                .withProperty("app.auth.clients[1].client-id", "spa")
                .withProperty("app.auth.clients[1].type", "public")
                .withProperty(
                        "app.auth.clients[1].redirect-uris[0]", "https://app.example.test/cb");
    }

    private static List<String> failures(final MockEnvironment environment) {
        return new ProductionReadinessCheck(environment).failures();
    }

    @Test
    void validConfiguration_hasNoFailures() {
        assertThat(failures(valid())).isEmpty();
    }

    @Test
    void missingJwtKey_fails() {
        MockEnvironment env = valid().withProperty("app.auth.jwt.rsa-private-key-file", "");

        assertThat(failures(env)).singleElement().asString().contains("signing key");
    }

    @Test
    void generateIfMissing_fails() {
        MockEnvironment env = valid().withProperty("app.auth.jwt.generate-if-missing", "true");

        assertThat(failures(env))
                .singleElement()
                .asString()
                .contains("app.auth.jwt.generate-if-missing (AUTH_JWT_GENERATE_IF_MISSING)");
    }

    @Test
    void missingMfaKey_fails() {
        MockEnvironment env = valid().withProperty("app.auth.mfa.encryption-key", "");

        assertThat(failures(env))
                .singleElement()
                .asString()
                .contains("APP_AUTH_MFA_ENCRYPTION_KEY")
                .contains("not set");
    }

    @Test
    void developmentMfaKey_fails() {
        MockEnvironment env = valid().withProperty("app.auth.mfa.encryption-key", DEV_MFA_KEY);

        assertThat(failures(env))
                .singleElement()
                .asString()
                .contains("publicly known development key")
                .doesNotContain(DEV_MFA_KEY);
    }

    @Test
    void defaultResetSecretAndSalt_failSeparately() {
        MockEnvironment env =
                valid().withProperty("spring.security.client.secret", "enc-secret")
                        .withProperty("spring.security.client.salt", "enc-salt");

        assertThat(failures(env)).hasSize(2);
        assertThat(failures(env).get(0)).contains("ENCRYPT_SECRET");
        assertThat(failures(env).get(1)).contains("ENCRYPT_SALT");
    }

    @Test
    void defaultDatasourcePassword_fails() {
        MockEnvironment env = valid().withProperty("spring.datasource.password", "test_pass");

        assertThat(failures(env))
                .singleElement()
                .asString()
                .contains("spring.datasource.password")
                .doesNotContain("test_pass");
    }

    @Test
    void wildcardOrigin_usesTheCorsMessage() {
        MockEnvironment env = valid().withProperty("app.auth.cors.allowed-origins", "*");

        assertThat(failures(env))
                .containsExactly(CorsAllowlistConfiguration.WILDCARD_IN_PRODUCTION);
    }

    @Test
    void knownDevelopmentClientSecret_fails() {
        MockEnvironment env = valid().withProperty("app.auth.clients[0].secret", "albedo-secret");

        assertThat(failures(env))
                .singleElement()
                .asString()
                .contains("app.auth.clients[0].secret")
                .contains("known development client secret")
                .doesNotContain("albedo-secret");
    }

    @Test
    void configuredDevClientSecret_failsEvenWhenUnknownToTheCheck() {
        MockEnvironment env =
                valid().withProperty("app.auth.albedo.dev-client-secret", "my-own-dev-secret-xyz")
                        .withProperty("app.auth.clients[0].secret", "my-own-dev-secret-xyz");

        assertThat(failures(env)).singleElement().asString().contains("development");
    }

    @Test
    void shortClientSecret_fails() {
        MockEnvironment env = valid().withProperty("app.auth.clients[0].secret", "short-one");

        assertThat(failures(env))
                .singleElement()
                .asString()
                .contains("shorter than " + ProductionReadinessCheck.MIN_CLIENT_SECRET_LENGTH)
                .doesNotContain("short-one");
    }

    @Test
    void browserClientWithoutOrigins_fails() {
        MockEnvironment env = valid().withProperty("app.auth.cors.allowed-origins", "");

        assertThat(failures(env))
                .singleElement()
                .asString()
                .contains("app.auth.cors.allowed-origins")
                .contains("'spa'");
    }

    @Test
    void mobileCustomSchemeClientWithoutOrigins_passes() {
        MockEnvironment env =
                valid().withProperty("app.auth.cors.allowed-origins", "")
                        .withProperty(
                                "app.auth.clients[1].redirect-uris[0]",
                                "org.example.app:/oauth2redirect");

        assertThat(failures(env)).isEmpty();
    }

    @Test
    void loopbackOnlyPublicClientWithoutOrigins_passes() {
        MockEnvironment env =
                valid().withProperty("app.auth.cors.allowed-origins", "")
                        .withProperty(
                                "app.auth.clients[1].redirect-uris[0]",
                                "http://127.0.0.1/callback");

        assertThat(failures(env)).isEmpty();
    }

    @Test
    void confidentialClientWithHttpsRedirect_isNotABrowserClient() {
        MockEnvironment env =
                valid().withProperty("app.auth.cors.allowed-origins", "")
                        .withProperty("app.auth.clients[1].type", "confidential")
                        .withProperty("app.auth.clients[1].secret", SECRET + "2");

        assertThat(failures(env)).isEmpty();
    }

    @Test
    void context_failsOnceListingEveryFailedSetting() {
        runner.withPropertyValues(
                        "app.auth.jwt.generate-if-missing=true",
                        "app.auth.cors.allowed-origins=*",
                        "spring.security.client.secret=enc-secret",
                        "spring.security.client.salt=enc-salt",
                        "spring.datasource.password=test_pass",
                        "app.auth.clients[0].client-id=web",
                        "app.auth.clients[0].secret=albedo-secret")
                .run(
                        context ->
                                assertThat(context)
                                        .getFailure()
                                        .isInstanceOf(IllegalStateException.class)
                                        .hasMessageContaining("app.auth.jwt.rsa-private-key-file")
                                        .hasMessageContaining("app.auth.jwt.generate-if-missing")
                                        .hasMessageContaining("app.auth.mfa.encryption-key")
                                        .hasMessageContaining("ENCRYPT_SECRET")
                                        .hasMessageContaining("ENCRYPT_SALT")
                                        .hasMessageContaining("spring.datasource.password")
                                        .hasMessageContaining("wildcard")
                                        .hasMessageContaining("app.auth.clients[0].secret")
                                        .hasMessageNotContaining("albedo-secret")
                                        .hasMessageNotContaining("test_pass"));
    }

    @Test
    void context_startsWhenFullyConfigured() {
        runner.withPropertyValues(
                        "app.auth.jwt.rsa-private-key-file=/run/secrets/jwt.pem",
                        "app.auth.mfa.encryption-key=" + MFA_KEY,
                        "spring.security.client.secret=random-reset-secret-1",
                        "spring.security.client.salt=random-reset-salt-1",
                        "spring.datasource.password=strong-database-password",
                        "app.auth.cors.allowed-origins=https://app.example.test",
                        "app.auth.clients[0].client-id=web",
                        "app.auth.clients[0].secret=" + SECRET)
                .run(context -> assertThat(context).hasNotFailed());
    }

    @Test
    void check_isInactiveOutsideProd() {
        new ApplicationContextRunner()
                .withUserConfiguration(ProductionReadinessConfiguration.class)
                .withInitializer(context -> context.getEnvironment().setActiveProfiles("dev"))
                .withPropertyValues("spring.datasource.password=test_pass")
                .run(context -> assertThat(context).hasNotFailed());
    }
}

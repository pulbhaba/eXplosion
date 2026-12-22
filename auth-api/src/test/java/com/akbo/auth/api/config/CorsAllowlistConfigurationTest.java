package com.akbo.auth.api.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.env.PropertiesPropertySourceLoader;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.core.env.MutablePropertySources;
import org.springframework.core.env.PropertySource;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.core.env.SystemEnvironmentPropertySource;
import org.springframework.core.io.ClassPathResource;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;

import java.io.IOException;
import java.util.List;
import java.util.Map;

/** The CORS allowlist, its production check, and the origins the shipped profiles configure. */
class CorsAllowlistConfigurationTest {

    private final ApplicationContextRunner runner =
            new ApplicationContextRunner().withUserConfiguration(CorsAllowlistConfiguration.class);

    @Test
    void listedOrigin_isAllowed_andOthersAreNot() {
        CorsConfiguration configuration =
                configuration(
                        CorsAllowlistConfiguration.corsConfigurationSource(
                                properties(" https://app.example.test ", ""), false));

        assertThat(configuration.checkOrigin("https://app.example.test"))
                .isEqualTo("https://app.example.test");
        assertThat(configuration.checkOrigin("https://evil.example.test")).isNull();
        assertThat(configuration.checkOrigin("http://app.example.test")).isNull();
        assertThat(configuration.getAllowCredentials()).isFalse();
    }

    @Test
    void noOriginConfigured_allowsNoOrigin() {
        CorsConfiguration configuration =
                configuration(
                        CorsAllowlistConfiguration.corsConfigurationSource(properties(), true));

        assertThat(configuration.getAllowedOrigins()).isEmpty();
        assertThat(configuration.checkOrigin("https://app.example.test")).isNull();
    }

    @Test
    void wildcard_failsStartupInProduction() {
        runner.withPropertyValues("app.auth.cors.allowed-origins=https://app.example.test,*")
                .withInitializer(context -> context.getEnvironment().setActiveProfiles("prod"))
                .run(
                        context ->
                                assertThat(context)
                                        .getFailure()
                                        .rootCause()
                                        .isInstanceOf(IllegalStateException.class)
                                        .hasMessageContaining("app.auth.cors.allowed-origins")
                                        .hasMessageContaining("prod"));
    }

    @Test
    void wildcard_isAcceptedOutsideProduction() {
        runner.withPropertyValues("app.auth.cors.allowed-origins=*")
                .withInitializer(context -> context.getEnvironment().setActiveProfiles("dev"))
                .run(
                        context -> {
                            assertThat(context).hasNotFailed();
                            assertThat(
                                            configuration(
                                                            context.getBean(
                                                                    CorsConfigurationSource.class))
                                                    .checkOrigin("https://any.example.test"))
                                    .isEqualTo("*");
                        });
    }

    @Test
    void listedOrigins_startInProduction() {
        assertThatCode(
                        () ->
                                CorsAllowlistConfiguration.corsConfigurationSource(
                                        properties("https://app.example.test"), true))
                .doesNotThrowAnyException();
    }

    @Test
    void defaultProfile_allowsNoOrigin_andReadsTheVariable() throws IOException {
        assertThat(origins(environment(false, false, Map.of()))).isEmpty();
        assertThat(
                        origins(
                                environment(
                                        false,
                                        false,
                                        Map.of(
                                                "APP_AUTH_CORS_ALLOWED_ORIGINS",
                                                "https://a.example.test,https://b.example.test"))))
                .containsExactly("https://a.example.test", "https://b.example.test");
    }

    @Test
    void albedoProfile_withDev_allowsTheFrontendDevServer_andTheVariableWins() throws IOException {
        assertThat(origins(environment(true, true, Map.of())))
                .containsExactly("http://localhost:8081", "http://127.0.0.1:8081");
        assertThat(
                        origins(
                                environment(
                                        true,
                                        true,
                                        Map.of(
                                                "APP_AUTH_CORS_ALLOWED_ORIGINS",
                                                "https://albedo.example.test"))))
                .containsExactly("https://albedo.example.test");
    }

    @Test
    void albedoProfile_withoutDev_allowsOnlyTheConfiguredOrigins() throws IOException {
        assertThat(origins(environment(true, false, Map.of()))).isEmpty();
        assertThat(
                        origins(
                                environment(
                                        true,
                                        false,
                                        Map.of(
                                                "APP_AUTH_CORS_ALLOWED_ORIGINS",
                                                "https://albedo.example.test"))))
                .containsExactly("https://albedo.example.test");
    }

    private static CorsProperties properties(final String... origins) {
        CorsProperties properties = new CorsProperties();
        properties.setAllowedOrigins(List.of(origins));
        return properties;
    }

    private static CorsConfiguration configuration(final CorsConfigurationSource source) {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/oauth2/token");
        CorsConfiguration configuration = source.getCorsConfiguration(request);
        assertThat(configuration).isNotNull();
        return configuration;
    }

    private static List<String> origins(final StandardEnvironment environment) {
        CorsProperties properties =
                Binder.get(environment).bindOrCreate("app.auth.cors", CorsProperties.class);
        return configuration(CorsAllowlistConfiguration.corsConfigurationSource(properties, true))
                .getAllowedOrigins();
    }

    /** application.properties, the albedo and dev profiles on top, then the given environment. */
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
        return new PropertiesPropertySourceLoader().load(name, new ClassPathResource(name)).get(0);
    }
}

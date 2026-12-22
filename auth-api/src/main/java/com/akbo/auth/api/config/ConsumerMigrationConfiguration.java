package com.akbo.auth.api.config;

import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.MigrationInfo;
import org.flywaydb.core.api.MigrationVersion;
import org.flywaydb.core.api.configuration.FluentConfiguration;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.flyway.FlywayConfigurationCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Adds the migration locations of a project that consumes eXplosion ({@code
 * app.auth.extra-migration-locations}) to the core {@code classpath:db/migration} location.
 *
 * <p>Core migrations own versions below {@value #FIRST_CONSUMER_VERSION}; consumer migrations must
 * be {@value #FIRST_CONSUMER_VERSION} or higher, so they never collide with a future core
 * migration. A consumer location with a lower version stops startup.
 */
@Configuration
public class ConsumerMigrationConfiguration {

    /** The first version a consumer migration may use. */
    public static final long FIRST_CONSUMER_VERSION = 1000;

    /**
     * Customizes Flyway with the consumer locations.
     *
     * @param extraLocations comma-separated Flyway locations, empty for none
     * @return the customizer
     */
    @Bean
    FlywayConfigurationCustomizer consumerMigrationLocations(
            @Value("${app.auth.extra-migration-locations:}") final String extraLocations) {
        return configuration -> addLocations(configuration, extraLocations);
    }

    /**
     * Appends the consumer locations to the configured ones after checking their versions.
     *
     * @param configuration the Flyway configuration, with its data source set
     * @param extraLocations comma-separated Flyway locations
     */
    public static void addLocations(
            final FluentConfiguration configuration, final String extraLocations) {
        List<String> locations =
                Arrays.stream(extraLocations.split(","))
                        .map(String::trim)
                        .filter(location -> !location.isEmpty())
                        .toList();
        if (locations.isEmpty()) {
            return;
        }
        for (String location : locations) {
            checkVersions(configuration, location);
        }
        List<String> all =
                new ArrayList<>(
                        Arrays.stream(configuration.getLocations()).map(Object::toString).toList());
        all.addAll(locations);
        configuration.locations(all.toArray(String[]::new));
    }

    private static void checkVersions(
            final FluentConfiguration configuration, final String location) {
        Flyway scan =
                Flyway.configure()
                        .dataSource(configuration.getDataSource())
                        .locations(location)
                        .ignoreMigrationPatterns("*:*")
                        .load();
        MigrationVersion first =
                MigrationVersion.fromVersion(Long.toString(FIRST_CONSUMER_VERSION));
        for (MigrationInfo info : scan.info().all()) {
            MigrationVersion version = info.getVersion();
            if (info.getState().isResolved() && version != null && version.compareTo(first) < 0) {
                throw new IllegalStateException(
                        "Consumer migration "
                                + info.getScript()
                                + " in "
                                + location
                                + " has version "
                                + version
                                + "; consumer migrations must use V"
                                + FIRST_CONSUMER_VERSION
                                + " or higher (app.auth.extra-migration-locations)");
            }
        }
    }
}

package com.akbo.auth.api.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.configuration.FluentConfiguration;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.UUID;
import java.util.stream.Stream;

class ConsumerMigrationConfigurationTest {

    @TempDir Path consumer;

    @Test
    void consumerMigrationV1000_runsAfterTheCoreMigrations() throws IOException {
        Files.writeString(
                consumer.resolve("V1000__consumer_table.sql"),
                "CREATE TABLE consumer_table (id INT PRIMARY KEY);\n"
                        + "INSERT INTO consumer_table SELECT COUNT(*) FROM core_table;");
        DriverManagerDataSource dataSource = dataSource();
        FluentConfiguration configuration = coreConfiguration(dataSource);

        ConsumerMigrationConfiguration.addLocations(configuration, "filesystem:" + consumer);
        configuration.load().migrate();

        List<String> versions =
                new JdbcTemplate(dataSource)
                        .queryForList(
                                "SELECT \"version\" FROM \"flyway_schema_history\" WHERE"
                                        + " \"version\" IS NOT NULL ORDER BY \"installed_rank\"",
                                String.class);
        assertThat(versions).containsExactly("1", "1000");

        // A later start finds the applied core versions in the history: not a consumer violation
        FluentConfiguration restart = coreConfiguration(dataSource);
        ConsumerMigrationConfiguration.addLocations(restart, "filesystem:" + consumer);
        restart.load().migrate();
    }

    @Test
    void consumerMigrationBelowV1000_isRefused() throws IOException {
        Files.writeString(consumer.resolve("V5__too_low.sql"), "CREATE TABLE t (id INT);");
        FluentConfiguration configuration = coreConfiguration(dataSource());

        assertThatThrownBy(
                        () ->
                                ConsumerMigrationConfiguration.addLocations(
                                        configuration, "filesystem:" + consumer))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("V5__too_low.sql")
                .hasMessageContaining("V1000");
    }

    @Test
    void noExtraLocations_leavesTheConfigurationUnchanged() {
        FluentConfiguration configuration = coreConfiguration(dataSource());

        ConsumerMigrationConfiguration.addLocations(configuration, " ");

        assertThat(configuration.getLocations()).hasSize(1);
    }

    @Test
    void coreMigrations_stayBelowTheConsumerRange() throws IOException {
        try (Stream<Path> files = Files.list(Path.of("src/main/resources/db/migration"))) {
            List<Long> versions =
                    files.map(path -> path.getFileName().toString())
                            .filter(name -> name.startsWith("V"))
                            .map(name -> Long.parseLong(name.substring(1, name.indexOf("__"))))
                            .toList();
            assertThat(versions).isNotEmpty();
            assertThat(versions)
                    .allMatch(
                            version ->
                                    version
                                            < ConsumerMigrationConfiguration
                                                    .FIRST_CONSUMER_VERSION);
        }
    }

    private static FluentConfiguration coreConfiguration(final DriverManagerDataSource dataSource) {
        return Flyway.configure()
                .dataSource(dataSource)
                .locations("classpath:db/consumer-test-core");
    }

    private static DriverManagerDataSource dataSource() {
        return new DriverManagerDataSource(
                "jdbc:h2:mem:consumer-" + UUID.randomUUID() + ";DB_CLOSE_DELAY=-1", "sa", "");
    }
}

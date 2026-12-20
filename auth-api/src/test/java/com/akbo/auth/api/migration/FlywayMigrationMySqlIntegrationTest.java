package com.akbo.auth.api.migration;

import static org.assertj.core.api.Assertions.assertThat;
import com.akbo.auth.api.AuthApplication;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIf;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.jdbc.datasource.init.ResourceDatabasePopulator;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.containers.MySQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Runs the Flyway migrations against MySQL 8.0, the production database, and starts the service
 * with {@code ddl-auto=validate}. Skipped when no Docker daemon is available, except in CI ({@code
 * CI=true}), where a missing daemon fails the test instead.
 */
@Testcontainers
@EnabledIf("dockerAvailableOrCi")
class FlywayMigrationMySqlIntegrationTest {

    private static final String SAS_SCHEMA_SCRIPTS =
            "classpath:org/springframework/security/oauth2/server/authorization/"
                    + "oauth2-authorization-schema.sql,"
                    + "classpath:org/springframework/security/oauth2/server/authorization/"
                    + "oauth2-authorization-consent-schema.sql,"
                    + "classpath:org/springframework/security/oauth2/server/authorization/client/"
                    + "oauth2-registered-client-schema.sql";

    @Container
    private static final MySQLContainer<?> MYSQL =
            new MySQLContainer<>("mysql:8.0").withUsername("root").withPassword("test");

    static boolean dockerAvailableOrCi() {
        return "true".equalsIgnoreCase(System.getenv("CI"))
                || DockerClientFactory.instance().isDockerAvailable();
    }

    @Test
    void emptyDatabase_runsEveryMigrationAndPassesValidation() {
        final String database = createDatabase("fresh");

        try (ConfigurableApplicationContext context = startService(database)) {
            assertThat(context.isRunning()).isTrue();
        }

        final JdbcTemplate jdbc = jdbc(database);
        assertThat(historyType(database, "1")).containsExactly("SQL");
        assertNoPendingMigrations(database);
        assertThat(jdbc.queryForObject("select count(*) from roles", Integer.class)).isEqualTo(4);
        assertThat(
                        jdbc.queryForObject(
                                "select count(*) from oauth2_registered_client", Integer.class))
                .isPositive();
    }

    @Test
    void databaseCreatedByTheLastBuildBeforeFlyway_isBaselinedAndKeepsItsData() {
        final String database = createDatabase("legacy_dev");
        // A database the last pre-Flyway build created: the V1 tables, no schema history table.
        loadScript(database, "db/migration/V1__baseline.sql");
        jdbc(database)
                .update(
                        "insert into users (id, username, display_name, failed_login_attempts)"
                                + " values (42, 'kept', 'Pen', 0)");

        try (ConfigurableApplicationContext context = startService(database)) {
            assertThat(context.isRunning()).isTrue();
        }

        assertThat(historyType(database, "1")).containsExactly("BASELINE");
        assertNoPendingMigrations(database);
        assertSameSchema(database, migratedReference("reference_dev"));
        assertThat(
                        jdbc(database)
                                .queryForMap(
                                        "select username, display_name from users where id = 42"))
                .containsEntry("username", "kept")
                .containsEntry("display_name", "Pen");
    }

    @Test
    void databaseCreatedByRelease010_isBaselinedReconciledAndKeepsItsData() {
        final String database = createDatabase("legacy_v010");
        // Schema dump of a database created by release v0.1.0: no pen name columns.
        loadScript(database, "db/fixtures/v0.1.0-schema.sql");
        jdbc(database)
                .update(
                        "insert into users (id, username, failed_login_attempts)"
                                + " values (42, 'kept', 0)");

        try (ConfigurableApplicationContext context = startService(database)) {
            assertThat(context.isRunning()).isTrue();
        }

        assertThat(historyType(database, "1")).containsExactly("BASELINE");
        assertThat(historyType(database, "2")).containsExactly("SQL");
        assertNoPendingMigrations(database);
        assertSameSchema(database, migratedReference("reference_v010"));
        assertThat(
                        jdbc(database)
                                .queryForMap(
                                        "select username, display_name from users where id = 42"))
                .containsEntry("username", "kept")
                .containsEntry("display_name", null);
    }

    @Test
    void migratedSchema_matchesTheSchemaHibernateGeneratesFromTheEntities() {
        final String migrated = migratedReference("migrated");

        final String generated = createDatabase("hibernate_generated");
        try (ConfigurableApplicationContext context =
                startService(
                        generated,
                        "--spring.flyway.enabled=false",
                        "--spring.jpa.hibernate.ddl-auto=create",
                        "--spring.sql.init.mode=always",
                        "--spring.sql.init.schema-locations=" + SAS_SCHEMA_SCRIPTS)) {
            assertThat(context.isRunning()).isTrue();
        }

        assertSameSchema(migrated, generated);
        assertThat(jdbc(migrated).queryForObject("select next_val from user_sequence", Long.class))
                .isEqualTo(100000L);
    }

    /** A new database brought to the latest version by the migrations alone. */
    private static String migratedReference(final String name) {
        final String database = createDatabase(name);
        flyway(database).migrate();
        return database;
    }

    private static void assertSameSchema(final String actual, final String expected) {
        final List<Map<String, Object>> actualSchema = describeSchema(actual);
        final List<Map<String, Object>> expectedSchema = describeSchema(expected);
        assertThat(difference(actualSchema, expectedSchema))
                .as("only in %s, not in %s", actual, expected)
                .isEmpty();
        assertThat(difference(expectedSchema, actualSchema))
                .as("only in %s, not in %s", expected, actual)
                .isEmpty();
    }

    private static List<String> historyType(final String database, final String version) {
        return jdbc(database)
                .queryForList(
                        "select type from flyway_schema_history where version = ?",
                        String.class,
                        version);
    }

    private static void loadScript(final String database, final String classpathLocation) {
        new ResourceDatabasePopulator(new ClassPathResource(classpathLocation))
                .execute(dataSource(database));
    }

    private static ConfigurableApplicationContext startService(
            final String database, final String... extraArgs) {
        final List<String> args =
                new ArrayList<>(
                        List.of(
                                "--server.port=0",
                                "--spring.datasource.url=" + jdbcUrl(database),
                                "--spring.datasource.username=" + MYSQL.getUsername(),
                                "--spring.datasource.password=" + MYSQL.getPassword(),
                                "--spring.jpa.show-sql=false",
                                "--logging.level.root=warn",
                                "--app.auth.jwt.generate-if-missing=true",
                                "--app.auth.jwt.generated-key-file="
                                        + "build/test-data/migration-jwt-signing-key.pem"));
        args.addAll(List.of(extraArgs));
        return new SpringApplicationBuilder(AuthApplication.class).run(args.toArray(String[]::new));
    }

    private static void assertNoPendingMigrations(final String database) {
        assertThat(flyway(database).info().pending()).isEmpty();
    }

    private static Flyway flyway(final String database) {
        return Flyway.configure()
                .dataSource(dataSource(database))
                .locations("classpath:db/migration")
                .load();
    }

    /**
     * Table collations, columns, indexes and foreign keys of every table except Flyway's history
     * table.
     */
    private static List<Map<String, Object>> describeSchema(final String database) {
        final JdbcTemplate jdbc = jdbc(database);
        final List<Map<String, Object>> description = new ArrayList<>();
        description.addAll(
                jdbc.queryForList(
                        "select table_name, engine, table_collation from information_schema.tables"
                            + " where table_schema = ? and table_name <> 'flyway_schema_history'"
                            + " order by table_name",
                        database));
        description.addAll(
                jdbc.queryForList(
                        "select table_name, column_name, column_type, collation_name,"
                                + " is_nullable, column_default, extra"
                                + " from information_schema.columns where table_schema = ?"
                                + " and table_name <> 'flyway_schema_history'"
                                + " order by table_name, column_name",
                        database));
        description.addAll(
                jdbc.queryForList(
                        "select table_name, index_name, non_unique, seq_in_index, column_name"
                                + " from information_schema.statistics where table_schema = ?"
                                + " and table_name <> 'flyway_schema_history'"
                                + " order by table_name, index_name, seq_in_index",
                        database));
        description.addAll(
                jdbc.queryForList(
                        "select table_name, constraint_name, column_name,"
                                + " referenced_table_name, referenced_column_name"
                                + " from information_schema.key_column_usage"
                                + " where table_schema = ? and referenced_table_name is not null"
                                + " order by table_name, constraint_name, column_name",
                        database));
        return description;
    }

    private static List<Map<String, Object>> difference(
            final List<Map<String, Object>> rows, final List<Map<String, Object>> others) {
        final List<Map<String, Object>> difference = new ArrayList<>(rows);
        difference.removeAll(others);
        return difference;
    }

    private static String createDatabase(final String name) {
        jdbc(MYSQL.getDatabaseName()).execute("create database " + name);
        return name;
    }

    private static JdbcTemplate jdbc(final String database) {
        return new JdbcTemplate(dataSource(database));
    }

    private static DriverManagerDataSource dataSource(final String database) {
        return new DriverManagerDataSource(
                jdbcUrl(database), MYSQL.getUsername(), MYSQL.getPassword());
    }

    private static String jdbcUrl(final String database) {
        return "jdbc:mysql://"
                + MYSQL.getHost()
                + ":"
                + MYSQL.getMappedPort(MySQLContainer.MYSQL_PORT)
                + "/"
                + database;
    }
}

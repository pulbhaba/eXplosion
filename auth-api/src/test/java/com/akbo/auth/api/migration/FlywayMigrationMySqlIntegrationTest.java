package com.akbo.auth.api.migration;

import static org.assertj.core.api.Assertions.assertThat;
import com.akbo.auth.api.AuthApplication;
import com.akbo.auth.api.mfa.MfaService;
import com.akbo.auth.api.mfa.MfaSetup;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIf;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.jdbc.datasource.init.ResourceDatabasePopulator;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.session.FindByIndexNameSessionRepository;
import org.springframework.session.Session;
import org.springframework.session.jdbc.JdbcIndexedSessionRepository;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.mysql.MySQLContainer;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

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

    /** The token and attribute columns V3 widens from BLOB to MEDIUMBLOB (#66). */
    private static final List<String> AUTHORIZATION_BLOB_COLUMNS =
            List.of(
                    "attributes",
                    "authorization_code_value",
                    "authorization_code_metadata",
                    "access_token_value",
                    "access_token_metadata",
                    "oidc_id_token_value",
                    "oidc_id_token_metadata",
                    "refresh_token_value",
                    "refresh_token_metadata",
                    "user_code_value",
                    "user_code_metadata",
                    "device_code_value",
                    "device_code_metadata");

    /** The foreign keys of V4__add_mfa.sql, which the entities do not map. */
    private static final String[] MFA_FOREIGN_KEYS = {
        "alter table user_mfa add constraint fk_user_mfa_user foreign key (user_id)"
                + " references users (id) on delete cascade",
        "alter table user_mfa_recovery_codes add constraint fk_user_mfa_recovery_codes_user"
                + " foreign key (user_id) references users (id) on delete cascade"
    };

    /** The foreign keys of V8, which the entities do not map (they keep the account id). */
    private static final String[] V8_FOREIGN_KEYS = {
        "alter table email_verification_tokens add constraint fk_email_verification_tokens_user"
                + " foreign key (user_id) references users (id) on delete cascade",
        "alter table user_federated_identities add constraint fk_user_federated_identities_user"
                + " foreign key (user_id) references users (id) on delete cascade"
    };

    /** What V6__spring_session.sql changes in Spring Session's MySQL schema script. */
    private static final String[] SESSION_WIDENINGS = {
        "alter table SPRING_SESSION modify PRINCIPAL_NAME varchar(255)",
        "alter table SPRING_SESSION_ATTRIBUTES modify ATTRIBUTE_BYTES mediumblob not null"
    };

    /** Base64 of 32 zero bytes: a throwaway MFA encryption key for these tests only. */
    private static final String MFA_TEST_KEY = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    /** Larger than a MySQL BLOB (64 KiB), well within a MEDIUMBLOB (16 MiB). */
    private static final int LARGER_THAN_BLOB = 100 * 1024;

    @Container
    private static final MySQLContainer MYSQL =
            new MySQLContainer("mysql:8.0").withUsername("root").withPassword("test");

    // The albedo profile outside dev has no development secret: the deployment supplies one
    private static final String[] ALBEDO_ARGS = {
        "--spring.profiles.active=albedo", "--app.auth.client-secret=migration-test-secret"
    };

    static boolean dockerAvailableOrCi() {
        return "true".equalsIgnoreCase(System.getenv("CI"))
                || DockerClientFactory.instance().isDockerAvailable();
    }

    @Test
    void emptyDatabase_runsEveryMigrationAndPassesValidation() {
        final String database = createDatabase("fresh");

        try (ConfigurableApplicationContext context = startService(database, ALBEDO_ARGS)) {
            assertThat(context.isRunning()).isTrue();
            assertStoresLoginSessions(context);
        }

        final JdbcTemplate jdbc = jdbc(database);
        assertThat(historyType(database, "1")).containsExactly("SQL");
        assertNoPendingMigrations(database);
        assertAuthorizationBlobsAreMediumBlob(database);
        assertStoresAttributesLargerThanBlob(database);
        assertThat(jdbc.queryForObject("select count(*) from roles", Integer.class)).isEqualTo(4);
        final String clientsQuery =
                "select id, client_id, client_id_issued_at, client_secret, client_settings,"
                        + " token_settings from oauth2_registered_client order by id";
        final List<Map<String, Object>> clients = jdbc.queryForList(clientsQuery);
        assertThat(clients)
                .extracting(row -> row.get("id") + "=" + row.get("client_id"))
                .containsExactly(
                        "albedo-cli=albedo-cli",
                        "albedo-client=albedo-client",
                        "albedo-mobile=albedo-mobile");

        // A restart with unchanged configuration leaves the stored clients as they are
        try (ConfigurableApplicationContext context = startService(database, ALBEDO_ARGS)) {
            assertThat(context.isRunning()).isTrue();
        }
        assertThat(jdbc.queryForList(clientsQuery)).isEqualTo(clients);
    }

    @Test
    void databaseCreatedByTheLastBuildBeforeFlyway_isBaselinedAndKeepsItsData() {
        final String database = createDatabase("legacy_dev");
        // A database the last pre-Flyway build created: the V1 tables, no schema history table.
        loadScript(database, "db/migration/V1__baseline.sql");
        jdbc(database)
                .update(
                        "insert into users (id, username, display_name, failed_login_attempts)"
                                + " values (42, 'kept', 'Pen', 0), (43, 'kept-too', null, 0)");
        insertAuthorization(database);

        try (ConfigurableApplicationContext context = startService(database)) {
            assertThat(context.isRunning()).isTrue();
        }

        assertThat(historyType(database, "1")).containsExactly("BASELINE");
        assertThat(historyType(database, "3")).containsExactly("SQL");
        assertThat(historyType(database, "4")).containsExactly("SQL");
        assertThat(historyType(database, "5")).containsExactly("SQL");
        assertThat(historyType(database, "6")).containsExactly("SQL");
        assertThat(historyType(database, "7")).containsExactly("SQL");
        assertThat(historyType(database, "8")).containsExactly("SQL");
        assertNoPendingMigrations(database);
        assertSameSchema(database, migratedReference("reference_dev"));
        assertSubjectsBackfilled(database, 2);
        assertEmailsUnverified(database, 2);
        assertAuthorizationBlobsAreMediumBlob(database);
        assertAuthorizationKept(database);
        assertStoresAttributesLargerThanBlob(database);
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
        insertAuthorization(database);

        try (ConfigurableApplicationContext context = startService(database)) {
            assertThat(context.isRunning()).isTrue();
        }

        assertThat(historyType(database, "1")).containsExactly("BASELINE");
        assertThat(historyType(database, "2")).containsExactly("SQL");
        assertThat(historyType(database, "3")).containsExactly("SQL");
        assertThat(historyType(database, "4")).containsExactly("SQL");
        assertThat(historyType(database, "5")).containsExactly("SQL");
        assertThat(historyType(database, "6")).containsExactly("SQL");
        assertThat(historyType(database, "7")).containsExactly("SQL");
        assertThat(historyType(database, "8")).containsExactly("SQL");
        assertNoPendingMigrations(database);
        assertSameSchema(database, migratedReference("reference_v010"));
        assertSubjectsBackfilled(database, 1);
        assertEmailsUnverified(database, 1);
        assertAuthorizationBlobsAreMediumBlob(database);
        assertAuthorizationKept(database);
        assertThat(
                        jdbc(database)
                                .queryForMap(
                                        "select username, display_name from users where id = 42"))
                .containsEntry("username", "kept")
                .containsEntry("display_name", null);
    }

    /**
     * Racing first-time MFA setups of one account on MySQL, for many accounts: without the account
     * row lock, two setups that both find no {@code user_mfa} row collide on the insert (a deadlock
     * or a duplicate key). Every setup must succeed.
     */
    @Test
    void racingFirstMfaSetups_allSucceed() throws Exception {
        final String database = createDatabase("mfa_race");
        final int accounts = 20;

        try (ConfigurableApplicationContext context = startService(database)) {
            for (int id = 1; id <= accounts; id++) {
                jdbc(database)
                        .update(
                                "insert into users (id, username, password, failed_login_attempts,"
                                        + " subject) values (?, ?, '{noop}unused', 0, uuid())",
                                id,
                                "racer" + id);
            }
            final MfaService mfaService = context.getBean(MfaService.class);
            final ExecutorService executor = Executors.newFixedThreadPool(2);
            try {
                for (int id = 1; id <= accounts; id++) {
                    final String username = "racer" + id;
                    final CyclicBarrier start = new CyclicBarrier(2);
                    final List<Future<MfaSetup>> setups = new ArrayList<>();
                    for (int thread = 0; thread < 2; thread++) {
                        setups.add(
                                executor.submit(
                                        () -> {
                                            start.await(30, TimeUnit.SECONDS);
                                            return mfaService.startSetup(username);
                                        }));
                    }
                    for (Future<MfaSetup> setup : setups) {
                        assertThat(setup.get(60, TimeUnit.SECONDS).secret()).isNotBlank();
                    }
                }
            } finally {
                executor.shutdownNow();
            }
        }

        assertThat(
                        jdbc(database)
                                .queryForObject(
                                        "select count(*) from user_mfa"
                                                + " where pending_secret is not null",
                                        Integer.class))
                .isEqualTo(accounts);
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
                        "--spring.sql.init.schema-locations=" + SAS_SCHEMA_SCRIPTS,
                        "--spring.session.jdbc.initialize-schema=always")) {
            assertThat(context.isRunning()).isTrue();
        }
        // The Authorization Server's schema script is database-neutral and declares BLOB; its
        // documentation asks MySQL users to widen these columns, which V3 does. Apply the same
        // change so the comparison covers every other column.
        loadScript(generated, "db/migration/V3__widen_oauth2_authorization_blobs.sql");
        // The MFA entities keep the account id as a plain column (no association), so Hibernate
        // does not create the foreign keys V4 declares. Add them the same way V4 does.
        jdbc(generated).execute(MFA_FOREIGN_KEYS[0]);
        jdbc(generated).execute(MFA_FOREIGN_KEYS[1]);
        // The same for the verification links and linked identities of V8
        for (String foreignKey : V8_FOREIGN_KEYS) {
            jdbc(generated).execute(foreignKey);
        }
        // Hibernate 7 creates @CreationTimestamp and @UpdateTimestamp columns NOT NULL. The
        // migrated columns stay nullable: older rows may have no value.
        for (String table :
                List.of("password_change_request", "role_update_requests", "user_mfa", "users")) {
            jdbc(generated)
                    .execute(
                            "alter table "
                                    + table
                                    + " modify created_time datetime null,"
                                    + " modify last_updated_time datetime null");
        }
        // Spring Session's own MySQL script (not entities) with the two widenings V6 makes
        for (String widening : SESSION_WIDENINGS) {
            jdbc(generated).execute(widening);
        }

        assertSameSchema(migrated, generated);
        assertThat(jdbc(migrated).queryForObject("select next_val from user_sequence", Long.class))
                .isEqualTo(100000L);
    }

    /** A session with a signed-in context and a large attribute is stored and found again. */
    private static void assertStoresLoginSessions(final ConfigurableApplicationContext context) {
        @SuppressWarnings("unchecked")
        final FindByIndexNameSessionRepository<Session> sessions =
                (FindByIndexNameSessionRepository<Session>)
                        (FindByIndexNameSessionRepository<?>)
                                context.getBean(JdbcIndexedSessionRepository.class);
        final Session session = sessions.createSession();
        final String username = "s".repeat(200);
        session.setAttribute(
                "SPRING_SECURITY_CONTEXT",
                new SecurityContextImpl(
                        UsernamePasswordAuthenticationToken.authenticated(
                                username, null, List.of())));
        session.setAttribute("large", new byte[LARGER_THAN_BLOB]);
        sessions.save(session);

        assertThat(sessions.findByPrincipalName(username)).containsOnlyKeys(session.getId());
        assertThat((byte[]) sessions.findById(session.getId()).getAttribute("large"))
                .hasSize(LARGER_THAN_BLOB);
        sessions.deleteById(session.getId());
    }

    /**
     * Every account that existed before V5 has a subject: a distinct random (version 4) UUID, and
     * the column is unique and required.
     */
    private static void assertSubjectsBackfilled(final String database, final int accounts) {
        final JdbcTemplate jdbc = jdbc(database);
        final List<String> subjects =
                jdbc.queryForList("select subject from users order by id", String.class);
        assertThat(subjects)
                .hasSize(accounts)
                .doesNotHaveDuplicates()
                .allSatisfy(
                        subject ->
                                assertThat(subject)
                                        .matches(
                                                "[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}"
                                                        + "-[89ab][0-9a-f]{3}-[0-9a-f]{12}"));
        assertThat(
                        jdbc.queryForObject(
                                "select is_nullable from information_schema.columns"
                                        + " where table_schema = ? and table_name = 'users'"
                                        + " and column_name = 'subject'",
                                String.class,
                                database))
                .isEqualTo("NO");
        assertThat(
                        jdbc.queryForObject(
                                "select count(*) from information_schema.statistics"
                                        + " where table_schema = ? and table_name = 'users'"
                                        + " and index_name = 'uk_users_subject'"
                                        + " and non_unique = 0",
                                Integer.class,
                                database))
                .isEqualTo(1);
    }

    /**
     * Every account that existed before V8 starts with an unverified email address, the column is
     * required, and an insert that does not name it gets false.
     */
    private static void assertEmailsUnverified(final String database, final int accounts) {
        final JdbcTemplate jdbc = jdbc(database);
        assertThat(jdbc.queryForList("select email_verified from users", Boolean.class))
                .hasSize(accounts)
                .containsOnly(false);
        assertThat(
                        jdbc.queryForObject(
                                "select is_nullable from information_schema.columns"
                                        + " where table_schema = ? and table_name = 'users'"
                                        + " and column_name = 'email_verified'",
                                String.class,
                                database))
                .isEqualTo("NO");
        jdbc.update(
                "insert into users (id, username, failed_login_attempts, subject)"
                        + " values (900, 'after-v8', 0, uuid())");
        assertThat(
                        jdbc.queryForObject(
                                "select email_verified from users where id = 900", Boolean.class))
                .isFalse();
        jdbc.update("delete from users where id = 900");
    }

    private static void assertAuthorizationBlobsAreMediumBlob(final String database) {
        final List<Map<String, Object>> columns =
                jdbc(database)
                        .queryForList(
                                "select column_name, column_type, is_nullable, column_default"
                                        + " from information_schema.columns"
                                        + " where table_schema = ?"
                                        + " and table_name = 'oauth2_authorization'"
                                        + " and data_type like '%blob'",
                                database);
        assertThat(columns)
                .extracting(column -> column.get("COLUMN_NAME"))
                .containsExactlyInAnyOrderElementsOf(AUTHORIZATION_BLOB_COLUMNS);
        assertThat(columns)
                .allSatisfy(
                        column -> {
                            assertThat(column.get("COLUMN_TYPE")).isEqualTo("mediumblob");
                            assertThat(column.get("IS_NULLABLE")).isEqualTo("YES");
                            assertThat(column.get("COLUMN_DEFAULT")).isNull();
                        });
    }

    /** An authorization stored before the upgrade, with a token and its attributes. */
    private static void insertAuthorization(final String database) {
        jdbc(database)
                .update(
                        "insert into oauth2_authorization (id, registered_client_id,"
                                + " principal_name, authorization_grant_type, attributes,"
                                + " access_token_value, access_token_metadata)"
                                + " values ('kept-authorization', 'client', 'kept', 'password',"
                                + " ?, ?, ?)",
                        "{\"principal\":\"kept\"}".getBytes(StandardCharsets.UTF_8),
                        "kept-token".getBytes(StandardCharsets.UTF_8),
                        "{\"metadata\":true}".getBytes(StandardCharsets.UTF_8));
    }

    private static void assertAuthorizationKept(final String database) {
        final Map<String, Object> row =
                jdbc(database)
                        .queryForMap(
                                "select principal_name, attributes, access_token_value,"
                                        + " access_token_metadata from oauth2_authorization"
                                        + " where id = 'kept-authorization'");
        assertThat(row).containsEntry("principal_name", "kept");
        assertThat(new String((byte[]) row.get("attributes"), StandardCharsets.UTF_8))
                .isEqualTo("{\"principal\":\"kept\"}");
        assertThat(new String((byte[]) row.get("access_token_value"), StandardCharsets.UTF_8))
                .isEqualTo("kept-token");
        assertThat(new String((byte[]) row.get("access_token_metadata"), StandardCharsets.UTF_8))
                .isEqualTo("{\"metadata\":true}");
    }

    private static void assertStoresAttributesLargerThanBlob(final String database) {
        final byte[] attributes = new byte[LARGER_THAN_BLOB];
        Arrays.fill(attributes, (byte) 'a');
        final JdbcTemplate jdbc = jdbc(database);
        jdbc.update(
                "insert into oauth2_authorization (id, registered_client_id, principal_name,"
                        + " authorization_grant_type, attributes) values ('large', 'client',"
                        + " 'large', 'password', ?)",
                (Object) attributes);
        assertThat(
                        jdbc.queryForObject(
                                "select length(attributes) from oauth2_authorization"
                                        + " where id = 'large'",
                                Integer.class))
                .isEqualTo(LARGER_THAN_BLOB);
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
                                // Throwaway key; this test does not load the test profile.
                                "--app.auth.mfa.encryption-key=" + MFA_TEST_KEY,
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

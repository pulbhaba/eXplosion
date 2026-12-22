package com.akbo.auth.api.security;

import static org.assertj.core.api.Assertions.assertThat;
import com.akbo.auth.api.config.RoleCatalog;
import com.akbo.auth.api.config.RoleCatalog.RoleDefinition;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;

/** The {@code albedo} profile (active in the test properties) defines the four Albedo roles. */
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.MOCK,
        classes = com.akbo.auth.api.AuthApplication.class)
@TestPropertySource(locations = "classpath:application-test.properties")
class AlbedoRolesIntegrationTest {

    @Autowired RoleCatalog roleCatalog;

    @Test
    void albedoProfile_definesTheFourRolesWithTheirDescriptions() {
        assertThat(roleCatalog.all())
                .extracting(
                        RoleDefinition::name,
                        RoleDefinition::description,
                        RoleDefinition::requestable,
                        RoleDefinition::assignable)
                .containsExactly(
                        org.assertj.core.groups.Tuple.tuple(
                                "ROLE_ADMIN",
                                "Administration only: user management and role-request approval",
                                false,
                                true),
                        org.assertj.core.groups.Tuple.tuple(
                                "ROLE_USER",
                                "Reader rights: reading published novels and chapters",
                                false,
                                true),
                        org.assertj.core.groups.Tuple.tuple(
                                "ROLE_EDITOR",
                                "Writer rights: creating and publishing novels and chapters",
                                true,
                                true),
                        org.assertj.core.groups.Tuple.tuple(
                                "ROLE_POWER_USER", "Reserved; grants no rights", false, false));
    }
}

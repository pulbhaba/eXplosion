package com.akbo.auth.api.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import com.akbo.auth.api.config.RoleCatalog.RoleDefinition;
import com.akbo.auth.exception.BadRequestException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import java.util.List;

class RoleCatalogTest {

    private final ApplicationContextRunner runner =
            new ApplicationContextRunner()
                    .withUserConfiguration(AuthRolesConfiguration.class, RoleCatalog.class);

    @Test
    void withoutConfiguration_onlyTheCoreRolesExist() {
        RoleCatalog catalog = new RoleCatalog(new AuthRolesProperties());

        assertThat(catalog.all())
                .extracting(RoleDefinition::name)
                .containsExactly("ROLE_ADMIN", "ROLE_USER");
        assertThat(catalog.all()).noneMatch(RoleDefinition::requestable);
        assertThatThrownBy(() -> catalog.require("ROLE_EDITOR"))
                .isInstanceOf(BadRequestException.class)
                .hasMessageContaining("ROLE_EDITOR")
                .hasMessageContaining("ROLE_ADMIN, ROLE_USER");
        assertThatThrownBy(() -> catalog.requireRequestable("ROLE_USER"))
                .isInstanceOf(BadRequestException.class);
    }

    @Test
    void configuredRoles_areAddedAndCoreDescriptionsOverridden() {
        runner.withPropertyValues(
                        "app.auth.roles[0].name=ROLE_USER",
                        "app.auth.roles[0].description=Subscriber",
                        "app.auth.roles[1].name=ROLE_REVIEWER",
                        "app.auth.roles[1].description=Reviews submissions",
                        "app.auth.roles[1].requestable=true",
                        "app.auth.roles[2].name=ROLE_AUDITOR",
                        "app.auth.roles[2].assignable=false")
                .run(
                        context -> {
                            RoleCatalog catalog = context.getBean(RoleCatalog.class);
                            assertThat(catalog.all())
                                    .extracting(RoleDefinition::name)
                                    .containsExactly(
                                            "ROLE_ADMIN",
                                            "ROLE_USER",
                                            "ROLE_REVIEWER",
                                            "ROLE_AUDITOR");
                            assertThat(catalog.require("ROLE_USER").description())
                                    .isEqualTo("Subscriber");
                            assertThat(catalog.requireRequestable("ROLE_REVIEWER").description())
                                    .isEqualTo("Reviews submissions");
                            assertThatThrownBy(() -> catalog.requireRequestable("ROLE_AUDITOR"))
                                    .isInstanceOf(BadRequestException.class);
                            assertThatThrownBy(() -> catalog.requireAssignable("ROLE_AUDITOR"))
                                    .isInstanceOf(BadRequestException.class);
                            assertThat(catalog.assignableNames())
                                    .containsExactly("ROLE_ADMIN", "ROLE_USER", "ROLE_REVIEWER");
                        });
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "EDITOR",
                "role_editor",
                "ROLE_",
                "ROLE_ED ITOR",
                "ROLE_ÉDITOR",
                "ROLE_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            })
    void malformedName_failsStartup(final String name) {
        runner.withPropertyValues("app.auth.roles[0].name=" + name)
                .run(
                        context ->
                                assertThat(context)
                                        .hasFailed()
                                        .getFailure()
                                        .hasRootCauseInstanceOf(IllegalStateException.class));
    }

    @Test
    void missingName_failsStartup() {
        runner.withPropertyValues("app.auth.roles[0].description=No name")
                .run(context -> assertThat(context).hasFailed());
    }

    @Test
    void requestableAdmin_failsStartup() {
        runner.withPropertyValues(
                        "app.auth.roles[0].name=ROLE_ADMIN", "app.auth.roles[0].requestable=true")
                .run(
                        context ->
                                assertThat(context)
                                        .hasFailed()
                                        .getFailure()
                                        .rootCause()
                                        .hasMessageContaining("cannot be requestable"));
    }

    @Test
    void duplicateName_failsStartup() {
        runner.withPropertyValues(
                        "app.auth.roles[0].name=ROLE_EDITOR", "app.auth.roles[1].name=ROLE_EDITOR")
                .run(
                        context ->
                                assertThat(context)
                                        .hasFailed()
                                        .getFailure()
                                        .rootCause()
                                        .hasMessageContaining("configured twice"));
    }

    @Test
    void definitionsAreReadOnly() {
        RoleCatalog catalog = new RoleCatalog(new AuthRolesProperties());
        List<RoleDefinition> all = catalog.all();
        assertThatThrownBy(() -> all.add(all.get(0)))
                .isInstanceOf(UnsupportedOperationException.class);
    }
}

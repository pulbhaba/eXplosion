package com.akbo.auth.api.cli;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import com.akbo.auth.dao.repository.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;

import java.util.Set;

/** The command line validates roles against the configured set, not the Albedo one. */
@SpringBootTest(
        classes = AuthCliConfiguration.class,
        webEnvironment = SpringBootTest.WebEnvironment.NONE)
@TestPropertySource(
        locations = "classpath:application-test.properties",
        properties = {
            "spring.profiles.active=default",
            "spring.datasource.url=jdbc:h2:mem:auth-cli-roles-db;DB_CLOSE_DELAY=-1;MODE=MYSQL",
            "app.auth.roles[0].name=ROLE_REVIEWER"
        })
class LocalUserCommandServiceConfiguredRolesTest {

    private static final String PASSWORD = "StrongPassword1!";

    @Autowired LocalUserCommandService commandService;
    @Autowired UserRepository userRepository;

    @Test
    void addUser_acceptsAConfiguredRole() {
        LocalUserCommandService.UserSummary summary =
                commandService.addUser(
                        "cli-reviewer",
                        PASSWORD,
                        Set.of("ROLE_REVIEWER", "ROLE_USER"),
                        null,
                        null,
                        null,
                        true);

        assertThat(summary.roles()).containsExactlyInAnyOrder("ROLE_REVIEWER", "ROLE_USER");
        assertThat(userRepository.findByUsername("cli-reviewer")).isPresent();
    }

    @Test
    void addUser_refusesARoleThatIsNotConfigured() {
        assertThatThrownBy(
                        () ->
                                commandService.addUser(
                                        "cli-editor",
                                        PASSWORD,
                                        Set.of("ROLE_EDITOR"),
                                        null,
                                        null,
                                        null,
                                        true))
                .isInstanceOf(LocalUserCliException.class)
                .hasMessageContaining("ROLE_EDITOR")
                .hasMessageContaining("ROLE_REVIEWER");
        assertThat(userRepository.findByUsername("cli-editor")).isEmpty();
    }
}

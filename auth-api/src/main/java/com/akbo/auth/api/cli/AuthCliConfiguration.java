package com.akbo.auth.api.cli;

import com.akbo.auth.api.config.AuthRolesProperties;
import com.akbo.auth.api.config.PasswordHashingProperties;
import com.akbo.auth.api.config.RoleCatalog;
import com.akbo.auth.api.security.PasswordHashing;
import com.akbo.auth.dao.entity.User;
import com.akbo.auth.dao.repository.UserMfaRecoveryCodeRepository;
import com.akbo.auth.dao.repository.UserMfaRepository;
import com.akbo.auth.dao.repository.UserRepository;
import com.akbo.auth.dao.repository.UserRoleRepository;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnNotWebApplication;
import org.springframework.boot.autoconfigure.domain.EntityScan;
import org.springframework.boot.autoconfigure.security.servlet.SecurityAutoConfiguration;
import org.springframework.boot.autoconfigure.security.servlet.UserDetailsServiceAutoConfiguration;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;

/** Minimal no-web context used by the local user administration commands. */
@Configuration(proxyBeanMethods = false)
@ConditionalOnNotWebApplication
@EnableAutoConfiguration(
        exclude = {SecurityAutoConfiguration.class, UserDetailsServiceAutoConfiguration.class})
@EntityScan(basePackageClasses = User.class)
@EnableJpaRepositories(basePackageClasses = UserRepository.class)
@EnableConfigurationProperties({PasswordHashingProperties.class, AuthRolesProperties.class})
public class AuthCliConfiguration {

    /** The same encoder as the service, so passwords set here use the configured algorithm. */
    @Bean
    public PasswordEncoder cliPasswordEncoder(final PasswordHashingProperties passwordHashing) {
        return PasswordHashing.encoder(passwordHashing);
    }

    @Bean
    public RoleCatalog cliRoleCatalog(final AuthRolesProperties roles) {
        return new RoleCatalog(roles);
    }

    @Bean
    public LocalUserCommandService localUserCommandService(
            final UserRepository userRepository,
            final UserRoleRepository userRoleRepository,
            final PasswordEncoder passwordEncoder,
            final UserMfaRepository userMfaRepository,
            final UserMfaRecoveryCodeRepository recoveryCodeRepository,
            final JdbcTemplate jdbcTemplate,
            final RoleCatalog roleCatalog) {
        return new LocalUserCommandService(
                userRepository,
                userRoleRepository,
                passwordEncoder,
                userMfaRepository,
                recoveryCodeRepository,
                jdbcTemplate,
                roleCatalog);
    }
}

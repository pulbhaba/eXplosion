package com.akbo.auth.api;

import com.akbo.auth.api.cli.AuthCliLauncher;
import com.akbo.auth.api.cli.LocalUserCommandParser;
import com.akbo.auth.api.config.RoleCatalog;
import com.akbo.auth.dao.entity.UserRole;
import com.akbo.auth.dao.repository.UserRoleRepository;
import org.springframework.boot.CommandLineRunner;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.persistence.autoconfigure.EntityScan;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.ComponentScan;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;

@SpringBootApplication
@EntityScan(basePackages = {"com.akbo.auth"})
@ComponentScan(basePackages = {"com.akbo.auth"})
@EnableJpaRepositories(basePackages = {"com.akbo.auth"})
public class AuthApplication {

    public static void main(String[] args) {
        if (LocalUserCommandParser.isInvocation(args)) {
            final int exitCode = AuthCliLauncher.run(args);
            if (exitCode != 0) {
                System.exit(exitCode);
            }
            return;
        }
        SpringApplication.run(AuthApplication.class, args);
    }

    @Bean
    public CommandLineRunner demoData(
            UserRoleRepository userRoleRepository, RoleCatalog roleCatalog) {
        return args -> {
            roleCatalog.all().forEach(role -> userRoleRepository.save(new UserRole(role.name())));
        };
    }
}

package com.akbo.auth.api.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.core.env.Environment;

/** Registers the {@link ProductionReadinessCheck} when the {@code prod} profile is active. */
@Configuration(proxyBeanMethods = false)
@Profile("prod")
public class ProductionReadinessConfiguration {

    /** Static: a bean factory post-processor must exist before the configuration is built. */
    @Bean
    static ProductionReadinessCheck productionReadinessCheck(final Environment environment) {
        return new ProductionReadinessCheck(environment);
    }
}

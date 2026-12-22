package com.akbo.auth.api.config;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Configuration;

/** Registers {@link AuthRolesProperties}, which {@link RoleCatalog} validates at startup. */
@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(AuthRolesProperties.class)
public class AuthRolesConfiguration {}

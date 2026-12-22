package com.akbo.auth.api.config;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Configuration;

/** Binds the email verification and social account linking settings. */
@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties({EmailVerificationProperties.class, SocialLinkingProperties.class})
public class EmailVerificationConfiguration {}

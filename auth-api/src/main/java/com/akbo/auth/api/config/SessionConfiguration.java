package com.akbo.auth.api.config;

import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.convert.converter.Converter;
import org.springframework.core.convert.support.GenericConversionService;
import org.springframework.core.serializer.support.DeserializingConverter;
import org.springframework.core.serializer.support.SerializingConverter;
import org.springframework.security.core.session.SessionRegistry;
import org.springframework.session.FindByIndexNameSessionRepository;
import org.springframework.session.Session;
import org.springframework.session.config.SessionRepositoryCustomizer;
import org.springframework.session.jdbc.JdbcIndexedSessionRepository;
import org.springframework.session.security.SpringSessionBackedSessionRegistry;

/**
 * Hosted-login sessions (form login, the MFA step, social login and the authorization requests they
 * resume) are kept in the database by Spring Session JDBC, so any replica can continue a login
 * another replica started. Spring Boot configures the repository, the session filter and the cookie
 * from {@code spring.session.*} and {@code server.servlet.session.*}; the tables come from the
 * Flyway migration {@code V6__spring_session.sql}. See docs/14_Operations_v1.md, "Login sessions".
 */
@Configuration(proxyBeanMethods = false)
public class SessionConfiguration {

    private static final Log LOG = LogFactory.getLog(SessionConfiguration.class);

    /**
     * Login sessions by account, read from the session table through its principal-name index. A
     * session expired here (for example by a password change) is marked in the database, so every
     * replica refuses it on its next request.
     */
    @Bean
    public SessionRegistry sessionRegistry(
            final FindByIndexNameSessionRepository<? extends Session> sessionRepository) {
        return new SpringSessionBackedSessionRegistry<>(sessionRepository);
    }

    /**
     * Converts session attributes to and from the stored bytes with Java serialization, like Spring
     * Session's default. An attribute that can no longer be read, for example one written by a
     * newer or older release during a rolling upgrade, is read as absent instead of failing the
     * request: the user is signed out or the pending login restarts.
     */
    @Bean
    public SessionRepositoryCustomizer<JdbcIndexedSessionRepository> lenientSessionAttributes() {
        final ClassLoader classLoader = SessionConfiguration.class.getClassLoader();
        final GenericConversionService conversionService = new GenericConversionService();
        conversionService.addConverter(Object.class, byte[].class, new SerializingConverter());
        conversionService.addConverter(
                byte[].class, Object.class, lenient(new DeserializingConverter(classLoader)));
        return repository -> repository.setConversionService(conversionService);
    }

    static Converter<byte[], Object> lenient(final Converter<byte[], Object> delegate) {
        return source -> {
            try {
                return delegate.convert(source);
            } catch (RuntimeException ex) {
                LOG.warn(
                        "Ignoring a stored session attribute that cannot be deserialized: "
                                + ex.getMessage());
                return null;
            }
        };
    }
}

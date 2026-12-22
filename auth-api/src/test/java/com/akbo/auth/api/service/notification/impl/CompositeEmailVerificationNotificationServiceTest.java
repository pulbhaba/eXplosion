package com.akbo.auth.api.service.notification.impl;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import com.akbo.auth.api.service.notification.EmailSender;
import com.akbo.auth.dao.entity.User;
import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;

class CompositeEmailVerificationNotificationServiceTest {

    private static final String LINK = "https://auth.example.com/verify-email/secret-token";

    private final Logger logger =
            (Logger) LoggerFactory.getLogger(CompositeEmailVerificationNotificationService.class);
    private final ListAppender<ILoggingEvent> appender = new ListAppender<>();
    private Level previousLevel;

    @SuppressWarnings("unchecked")
    private final ObjectProvider<EmailSender> senders = mock(ObjectProvider.class);

    @BeforeEach
    void attachAppender() {
        previousLevel = logger.getLevel();
        logger.setLevel(Level.INFO);
        appender.start();
        logger.addAppender(appender);
    }

    @AfterEach
    void detachAppender() {
        logger.detachAppender(appender);
        logger.setLevel(previousLevel);
    }

    @Test
    void emailProviderWithoutSender_doesNotLogTheLink() {
        when(senders.getIfUnique()).thenReturn(null);

        service("email").notify(user(), "alice@example.com", LINK);

        assertThat(appender.list).isNotEmpty();
        assertThat(appender.list)
                .noneMatch(event -> event.getFormattedMessage().contains("secret-token"));
    }

    @Test
    void loggingProvider_logsTheLinkForDevelopment() {
        service("logging").notify(user(), "alice@example.com", LINK);

        assertThat(appender.list)
                .anyMatch(event -> event.getFormattedMessage().contains("secret-token"));
    }

    @Test
    void emailProvider_sendsTheLink() {
        final EmailSender sender = mock(EmailSender.class);
        when(senders.getIfUnique()).thenReturn(sender);

        service("email").notify(user(), "alice@example.com", LINK);

        verify(sender).send(anyString(), anyString(), contains(LINK));
        assertThat(appender.list)
                .noneMatch(event -> event.getFormattedMessage().contains("secret-token"));
    }

    private CompositeEmailVerificationNotificationService service(final String provider) {
        return new CompositeEmailVerificationNotificationService(
                senders, provider, "Verify", "Hello %s, %s");
    }

    private static User user() {
        final User user = new User();
        user.setUsername("alice");
        return user;
    }
}

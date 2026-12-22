package com.akbo.auth.api.service.notification;

/**
 * Sends one plain-text email through the active email provider (SMTP, AWS SES or SendGrid). Only
 * the provider selected by {@code notification.active-provider=email} and {@code
 * notification.email.provider} is registered, so at most one implementation exists.
 */
public interface EmailSender {

    /**
     * Sends {@code body} to {@code to}.
     *
     * @throws RuntimeException when the provider refuses or cannot be reached
     */
    void send(String to, String subject, String body);
}

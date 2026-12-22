package com.akbo.auth.api.service.notification.impl;

import com.akbo.auth.api.service.notification.EmailSender;
import com.akbo.auth.api.service.notification.EmailVerificationNotificationService;
import com.akbo.auth.dao.entity.User;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

/**
 * Sends email verification links through the same notification provider as password resets:
 *
 * <ul>
 *   <li>{@code notification.active-provider=logging}: the link is written to the log, as reset
 *       links are (development only).
 *   <li>{@code email}: the active email provider ({@code notification.email.provider}: SMTP, AWS
 *       SES or SendGrid) sends it with {@code notification.email.verification.subject} and {@code
 *       notification.email.verification.body-template} ({@code %s} the recipient's name, then the
 *       link). Without a usable email provider the link is logged, as for resets.
 *   <li>{@code sms}: nothing is sent. Proving control of an email address needs a message to that
 *       address, so a warning is logged without the link.
 * </ul>
 *
 * A provider failure is logged and not reported to the caller, as for resets.
 */
@Slf4j
@Service
public class CompositeEmailVerificationNotificationService
        implements EmailVerificationNotificationService {

    private final ObjectProvider<EmailSender> emailSenders;
    private final String activeProvider;
    private final String subject;
    private final String bodyTemplate;

    public CompositeEmailVerificationNotificationService(
            final ObjectProvider<EmailSender> emailSenders,
            @Value("${notification.active-provider:logging}") final String activeProvider,
            @Value("${notification.email.verification.subject:Email verification}")
                    final String subject,
            @Value(
                            "${notification.email.verification.body-template:Hello %s,%n%nConfirm"
                                    + " your email address by opening this link:%n%s%n}")
                    final String bodyTemplate) {
        this.emailSenders = emailSenders;
        this.activeProvider = activeProvider;
        this.subject = subject;
        this.bodyTemplate = bodyTemplate;
    }

    @Override
    public void notify(final User user, final String emailAddress, final String verificationLink) {
        if ("sms".equalsIgnoreCase(activeProvider)) {
            log.warn(
                    "Email verification for user {} was requested, but the active notification"
                            + " provider is sms, which cannot verify an email address. No link was"
                            + " sent.",
                    user.getUsername());
            return;
        }
        final EmailSender sender =
                "email".equalsIgnoreCase(activeProvider) ? emailSenders.getIfUnique() : null;
        if (sender == null) {
            if (!"logging".equalsIgnoreCase(activeProvider)) {
                // Never write a live verification link to the log because email is
                // misconfigured: only the explicitly chosen logging provider prints it.
                log.warn(
                        "No email provider is active for provider {}; the email verification"
                                + " link for user {} was not sent.",
                        activeProvider,
                        user.getUsername());
                return;
            }
            log.info(
                    "Email verification link for user {} would be delivered to {}: {}",
                    user.getUsername(),
                    emailAddress,
                    verificationLink);
            return;
        }
        final String body = String.format(bodyTemplate, recipientName(user), verificationLink);
        try {
            sender.send(emailAddress, subject, body);
            log.info(
                    "Email verification link for user {} sent via {}",
                    user.getUsername(),
                    sender.getClass().getSimpleName());
        } catch (RuntimeException ex) {
            log.error(
                    "Failed to send the email verification link via {}",
                    sender.getClass().getSimpleName(),
                    ex);
        }
    }

    private static String recipientName(final User user) {
        return user.getFirstName() != null && !user.getFirstName().isBlank()
                ? user.getFirstName()
                : user.getUsername();
    }
}

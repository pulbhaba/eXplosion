package com.akbo.auth.api.service.notification;

import com.akbo.auth.dao.entity.User;

/** Sends email verification links to the address they verify. */
public interface EmailVerificationNotificationService {

    /**
     * Delivers {@code verificationLink} to {@code emailAddress}, the account's address the link
     * verifies.
     */
    void notify(User user, String emailAddress, String verificationLink);
}

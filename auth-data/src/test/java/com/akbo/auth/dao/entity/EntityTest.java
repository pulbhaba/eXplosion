package com.akbo.auth.dao.entity;

import static org.junit.jupiter.api.Assertions.*;
import com.akbo.auth.dto.Role;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.HashSet;
import java.util.Set;

class EntityTest {

    @Test
    void lockCheck_readsTheGivenClock() {
        Instant now = Instant.parse("2026-08-23T12:00:00Z");
        User user = new User();
        user.setAccountNonLocked(false);
        user.setLockedUntil(LocalDateTime.of(2026, 8, 23, 12, 15));

        user.setLockClock(Clock.fixed(now, ZoneOffset.UTC));
        assertFalse(user.isAccountNonLocked());
        user.setLockClock(Clock.fixed(now.plusSeconds(15 * 60), ZoneOffset.UTC));
        assertTrue(user.isAccountNonLocked());

        assertTrue(user.isLockedAt(LocalDateTime.of(2026, 8, 23, 12, 14, 59)));
        assertFalse(user.isLockedAt(LocalDateTime.of(2026, 8, 23, 12, 15)));
        user.setLockedUntil(null);
        assertTrue(user.isLockedAt(LocalDateTime.of(2100, 1, 1, 0, 0)));
        user.setAccountNonLocked(true);
        assertFalse(user.isLockedAt(LocalDateTime.of(2026, 8, 23, 12, 0)));
    }

    @Test
    void subject_isAssignedOnceOnFirstSave() {
        User user = new User();
        assertNull(user.getSubject());

        user.assignSubject();
        String subject = user.getSubject();
        assertEquals(4, java.util.UUID.fromString(subject).version());
        user.assignSubject();
        assertEquals(subject, user.getSubject());

        User other = new User();
        other.assignSubject();
        assertNotEquals(subject, other.getSubject());
    }

    @Test
    void emailAddressChange_clearsVerification() {
        User user = new User();
        assertFalse(user.isEmailVerified());
        user.setEmailAddress("ada@example.com");
        user.setEmailVerified(true);

        // The same address keeps the verification
        user.setEmailAddress("ada@example.com");
        assertTrue(user.isEmailVerified());

        // Any other address, a change of letter case included, is not verified
        user.setEmailAddress("Ada@example.com");
        assertFalse(user.isEmailVerified());

        user.setEmailVerified(true);
        user.setEmailAddress(null);
        assertFalse(user.isEmailVerified());
    }

    @Test
    void testUserEntity() {
        User user = new User();
        user.setId(1L);
        user.setUsername("john");
        user.setPassword("pass");
        user.setAccountNonExpired(true);
        user.setAccountNonLocked(true);
        user.setCredentialsNonExpired(true);
        user.setEnabled(true);

        Set<UserRole> roles = new HashSet<>();
        roles.add(new UserRole(Role.ROLE_USER));
        user.setAuthorities(roles);

        assertEquals(1L, user.getId());
        assertEquals("john", user.getUsername());
        assertEquals("pass", user.getPassword());
        assertTrue(user.isAccountNonExpired());
        assertTrue(user.isAccountNonLocked());
        assertTrue(user.isCredentialsNonExpired());
        assertTrue(user.isEnabled());
        assertEquals(1, user.getAuthorities().size());

        User user2 = new User();
        user2.setId(1L);
        // Lombok Data/EqualsAndHashCode should consider ID
        assertEquals(user.getId(), user2.getId());
    }

    @Test
    void testPasswordChangeRequest() {
        PasswordChangeRequest request = new PasswordChangeRequest();
        request.setId(2L);
        User user = new User();
        request.setUser(user);
        request.setRandomString("abc");
        request.setExpired(false);
        request.setPasswordChanged(true);
        LocalDateTime now = LocalDateTime.now();
        request.setEmailNotificationSent(now);

        assertEquals(2L, request.getId());
        assertEquals(user, request.getUser());
        assertEquals("abc", request.getRandomString());
        assertFalse(request.getExpired());
        assertTrue(request.getPasswordChanged());
        assertEquals(now, request.getEmailNotificationSent());
    }
}

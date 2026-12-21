package com.akbo.auth.api.mfa;

import java.time.Instant;

/** TOTP codes for tests outside this package, which cannot reach {@link Totp} directly. */
public final class MfaTestCodes {

    private MfaTestCodes() {}

    /** The time step {@code instant} falls in. */
    public static long step(final Instant instant) {
        return Totp.step(instant);
    }

    /** The code of {@code base32Secret} for time step {@code step}. */
    public static String code(final String base32Secret, final long step) {
        return Totp.generate(Base32.decode(base32Secret), step, Totp.DIGITS);
    }

    /** A 6-digit code that matches none of the steps around {@code instant}. */
    public static String wrongCode(final String base32Secret, final Instant instant) {
        final long now = step(instant);
        for (int i = 0; ; i++) {
            final String candidate = String.format("%06d", i);
            boolean matches = false;
            for (long s = now - 2; s <= now + 2; s++) {
                matches |= candidate.equals(code(base32Secret, s));
            }
            if (!matches) {
                return candidate;
            }
        }
    }
}

package com.akbo.auth.api.controller;

import static com.akbo.auth.api.security.HostedPage.alert;
import static com.akbo.auth.api.security.HostedPage.csrfField;
import static com.akbo.auth.api.security.HostedPage.escape;
import com.akbo.auth.api.security.HostedPage;
import com.akbo.auth.api.service.PasswordService;
import com.akbo.auth.dto.PasswordChangeDto;
import com.akbo.auth.exception.BadRequestException;
import com.akbo.auth.exception.UnauthorizedException;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.nio.charset.StandardCharsets;

/**
 * The hosted pages of a password reset: asking for the email, and setting a new password with the
 * key of its link. Opening a link changes nothing, because mail scanners open links too.
 */
@RestController
@RequestMapping("/password-reset")
public class PasswordResetPageController {

    private static final MediaType HTML = new MediaType("text", "html", StandardCharsets.UTF_8);

    private final PasswordService passwordService;
    private final String signInUrl;

    public PasswordResetPageController(
            final PasswordService passwordService,
            @Value("${app.auth.password-reset.sign-in-url}") final String signInUrl) {
        this.passwordService = passwordService;
        this.signInUrl = signInUrl;
    }

    @GetMapping
    public ResponseEntity<String> requestPage(
            final HttpServletRequest request, final CsrfToken csrf) {
        return page(HttpStatus.OK, "Forgot your password?", requestForm(request, csrf, null));
    }

    @PostMapping
    public ResponseEntity<String> request(
            @RequestParam(name = "username", defaultValue = "") final String username,
            final HttpServletRequest request,
            final CsrfToken csrf) {
        final String name = username.trim();
        if (name.isEmpty()) {
            return page(
                    HttpStatus.BAD_REQUEST,
                    "Forgot your password?",
                    requestForm(request, csrf, "Enter your username."));
        }
        passwordService.RequestPasswordChange(name);
        // The same for every name, so it does not tell which accounts exist
        return page(
                HttpStatus.OK,
                "Check your messages",
                "<div class=\"login-form\" role=\"status\">\n"
                        + "<h2>Check your messages</h2>\n"
                        + "<p>If <strong>"
                        + escape(name)
                        + "</strong> has an account that we can reach, we sent it a link to set a"
                        + " new password. The link works once, and only for a short time.</p>\n"
                        + "<p class=\"hint\">Nothing after a few minutes? Look in your spam folder,"
                        + " and check the username.</p>\n"
                        + link(request.getContextPath() + "/password-reset", "Try again")
                        + "</div>\n");
    }

    @GetMapping("/{key}")
    public ResponseEntity<String> newPasswordPage(final CsrfToken csrf) {
        return page(HttpStatus.OK, "Set a new password", newPasswordForm(csrf, null));
    }

    @PostMapping("/{key}")
    public ResponseEntity<String> setNewPassword(
            @PathVariable("key") final String key,
            @RequestParam(name = "password", defaultValue = "") final String password,
            @RequestParam(name = "confirm", defaultValue = "") final String confirm,
            final HttpServletRequest request,
            final CsrfToken csrf) {
        if (!password.equals(confirm)) {
            return page(
                    HttpStatus.BAD_REQUEST,
                    "Set a new password",
                    newPasswordForm(csrf, "The two passwords do not match."));
        }
        final PasswordChangeDto change = new PasswordChangeDto();
        change.setRequestKey(key);
        change.setNewPassword(password);
        try {
            passwordService.changePassword(change);
        } catch (BadRequestException ex) { // the password policy; the link still works
            return page(
                    HttpStatus.BAD_REQUEST,
                    "Set a new password",
                    newPasswordForm(csrf, "That password does not meet the rules."));
        } catch (UnauthorizedException ex) {
            return page(
                    HttpStatus.GONE,
                    "This link no longer works",
                    "<div class=\"login-form\" role=\"alert\">\n"
                            + "<h2>This link no longer works</h2>\n"
                            + "<p>It was used, or is too old. Your password has not changed.</p>\n"
                            + link(
                                    request.getContextPath() + "/password-reset",
                                    "Ask for a new link")
                            + "</div>\n");
        }
        final String signIn =
                signInUrl.startsWith("/") ? request.getContextPath() + signInUrl : signInUrl;
        return page(
                HttpStatus.OK,
                "Your password is changed",
                "<div class=\"login-form\" role=\"status\">\n"
                    + "<h2>Your password is changed</h2>\n"
                    + "<p>Sign in with your new password.</p>\n"
                    + "<p class=\"hint\">Refused? After too many wrong tries an account can stay"
                    + " locked for a while. Wait, and try again.</p>\n"
                        + link(signIn, "Sign in")
                        + "</div>\n");
    }

    private static String requestForm(
            final HttpServletRequest request, final CsrfToken csrf, final String error) {
        // Without an action, a form is sent to the address of its page
        return "<form class=\"login-form\" method=\"post\">\n<h2>Forgot your password?</h2>\n"
                + alert(error)
                + """
                <p>Enter your username. We send you a link to set a new password.</p>
                <label for="username">Username</label>
                <input type="text" id="username" name="username" autocomplete="username" \
                autocapitalize="off" spellcheck="false" required autofocus>
                """
                + csrfField(csrf)
                + "<button type=\"submit\">Send the link</button>\n"
                + link(request.getContextPath() + "/login", "Back to sign in")
                + "</form>\n";
    }

    private static String newPasswordForm(final CsrfToken csrf, final String error) {
        return "<form class=\"login-form\" method=\"post\">\n<h2>Set a new password</h2>\n"
                + alert(error)
                + """
                <label for="password">New password</label>
                <input type="password" id="password" name="password" autocomplete="new-password" \
                aria-describedby="rules" required autofocus>
                <p class="hint" id="rules">At least 12 characters, with an uppercase letter, a \
                lowercase letter, a digit, and a special character. No spaces.</p>
                <label for="confirm">Confirm password</label>
                <input type="password" id="confirm" name="confirm" autocomplete="new-password" \
                required>
                """
                + csrfField(csrf)
                + "<button type=\"submit\">Change password</button>\n</form>\n";
    }

    private static String link(final String address, final String text) {
        return "<a class=\"back\" href=\"" + escape(address) + "\">" + text + "</a>\n";
    }

    private static ResponseEntity<String> page(
            final HttpStatus status, final String title, final String content) {
        return ResponseEntity.status(status)
                .contentType(HTML)
                // The address of the new-password page is a secret. Not "no-referrer": browsers
                // then
                // send the form with "Origin: null", which the CORS check refuses
                .header("Referrer-Policy", "same-origin")
                .body(HostedPage.render(title, content));
    }
}

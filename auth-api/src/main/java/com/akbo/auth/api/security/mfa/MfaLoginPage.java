package com.akbo.auth.api.security.mfa;

import com.akbo.auth.api.security.HostedPage;
import org.springframework.security.web.csrf.CsrfToken;

/** The server-rendered second-step page of the hosted login. */
final class MfaLoginPage {

    private static final String TITLE = "Two-factor authentication";

    private MfaLoginPage() {}

    static String render(final String contextPath, final CsrfToken csrfToken, final String error) {
        final String base = HostedPage.escape(contextPath);
        return HostedPage.render(
                TITLE,
                "<form class=\"login-form\" method=\"post\" action=\""
                        + base
                        + "/login/mfa\">\n<h2>"
                        + TITLE
                        + "</h2>\n"
                        + HostedPage.alert(error)
                        + """
                        <label for="code">Enter the code from your authenticator app</label>
                        <input type="text" id="code" name="code" autocomplete="one-time-code" \
                        autocapitalize="off" spellcheck="false" required autofocus>
                        <p class="hint">Lost your device? Enter one of your recovery codes instead.</p>
                        """
                        + HostedPage.csrfField(csrfToken)
                        + "<button type=\"submit\">Verify</button>\n<a class=\"back\" href=\""
                        + base
                        + "/login\">Back to sign in</a>\n</form>\n");
    }
}

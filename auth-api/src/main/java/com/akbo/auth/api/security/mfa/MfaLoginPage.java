package com.akbo.auth.api.security.mfa;

import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.util.HtmlUtils;

/** The server-rendered second-step page of the hosted login. */
final class MfaLoginPage {

    private MfaLoginPage() {}

    static String render(final String contextPath, final CsrfToken csrfToken, final String error) {
        final String base = HtmlUtils.htmlEscape(contextPath);
        final StringBuilder html = new StringBuilder(2048);
        html.append(
                """
                <!DOCTYPE html>
                <html lang="en">
                <head>
                <meta charset="utf-8">
                <meta name="viewport" content="width=device-width, initial-scale=1">
                <title>Two-factor authentication</title>
                <style>
                body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;\
                background:#f8f9fa;color:#212529;margin:0}
                .content{max-width:420px;margin:3rem auto;padding:0 1rem}
                .login-form{background:#fff;border:1px solid #dee2e6;border-radius:.375rem;padding:1.5rem}
                h2{font-size:1.5rem;margin:0 0 1rem}
                p{margin:0 0 1rem}
                label{display:block;margin-bottom:.5rem}
                input[type=text]{box-sizing:border-box;width:100%;padding:.5rem .75rem;font-size:1rem;\
                border:1px solid #ced4da;border-radius:.375rem;margin-bottom:1rem}
                button{width:100%;padding:.5rem;font-size:1rem;color:#fff;background:#0d6efd;\
                border:1px solid #0d6efd;border-radius:.375rem;cursor:pointer}
                .alert{color:#842029;background:#f8d7da;border:1px solid #f5c2c7;border-radius:.375rem;\
                padding:.75rem;margin-bottom:1rem}
                .hint{color:#6c757d;font-size:.875rem}
                .back{display:block;margin-top:1rem;text-align:center}
                </style>
                </head>
                <body>
                <div class="content">
                """);
        html.append("<form class=\"login-form\" method=\"post\" action=\"")
                .append(base)
                .append("/login/mfa\">\n");
        html.append("<h2>Two-factor authentication</h2>\n");
        if (error != null) {
            html.append("<div class=\"alert\" role=\"alert\">")
                    .append(HtmlUtils.htmlEscape(error))
                    .append("</div>\n");
        }
        html.append(
                """
                <label for="code">Enter the code from your authenticator app</label>
                <input type="text" id="code" name="code" autocomplete="one-time-code" \
                autocapitalize="off" spellcheck="false" required autofocus>
                <p class="hint">Lost your device? Enter one of your recovery codes instead.</p>
                """);
        if (csrfToken != null) {
            html.append("<input type=\"hidden\" name=\"")
                    .append(HtmlUtils.htmlEscape(csrfToken.getParameterName()))
                    .append("\" value=\"")
                    .append(HtmlUtils.htmlEscape(csrfToken.getToken()))
                    .append("\">\n");
        }
        html.append("<button type=\"submit\">Verify</button>\n");
        html.append("<a class=\"back\" href=\"")
                .append(base)
                .append("/login\">Back to sign in</a>\n");
        html.append("</form>\n</div>\n</body>\n</html>\n");
        return html.toString();
    }
}

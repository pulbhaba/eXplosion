package com.akbo.auth.api.security;

import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.util.HtmlUtils;

/** The frame shared by the server-rendered pages next to the hosted login. */
public final class HostedPage {

    private HostedPage() {}

    /** {@code content} is HTML: escape every value in it with {@link #escape}. */
    public static String render(final String title, final String content) {
        return """
        <!DOCTYPE html>
        <html lang="en">
        <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>%s</title>
        <style>
        body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;\
        background:#f8f9fa;color:#212529;margin:0}
        .content{max-width:420px;margin:3rem auto;padding:0 1rem}
        .login-form{background:#fff;border:1px solid #dee2e6;border-radius:.375rem;padding:1.5rem}
        h2{font-size:1.5rem;margin:0 0 1rem}
        p{margin:0 0 1rem;overflow-wrap:anywhere}
        label{display:block;margin-bottom:.5rem}
        input[type=text],input[type=password]{box-sizing:border-box;width:100%%;padding:.5rem .75rem;\
        font-size:1rem;border:1px solid #ced4da;border-radius:.375rem;margin-bottom:1rem}
        button{width:100%%;padding:.5rem;font-size:1rem;color:#fff;background:#0d6efd;\
        border:1px solid #0d6efd;border-radius:.375rem;cursor:pointer}
        .alert{color:#842029;background:#f8d7da;border:1px solid #f5c2c7;border-radius:.375rem;\
        padding:.75rem;margin-bottom:1rem}
        .hint{color:#6c757d;font-size:.875rem}
        .back{display:block;margin-top:1rem;text-align:center}
        </style>
        </head>
        <body>
        <div class="content">
        %s</div>
        </body>
        </html>
        """
                .formatted(escape(title), content);
    }

    public static String escape(final String value) {
        return HtmlUtils.htmlEscape(value);
    }

    /** An error above the fields, or nothing for {@code null}. */
    public static String alert(final String error) {
        return error == null
                ? ""
                : "<div class=\"alert\" role=\"alert\">" + escape(error) + "</div>\n";
    }

    public static String csrfField(final CsrfToken token) {
        return token == null
                ? ""
                : "<input type=\"hidden\" name=\""
                        + escape(token.getParameterName())
                        + "\" value=\""
                        + escape(token.getToken())
                        + "\">\n";
    }
}

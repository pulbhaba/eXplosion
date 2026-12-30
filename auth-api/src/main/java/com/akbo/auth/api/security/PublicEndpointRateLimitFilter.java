package com.akbo.auth.api.security;

import com.akbo.auth.api.config.RateLimitProperties;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.UrlPathHelper;

import java.io.IOException;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

// Runs ahead of the Spring Security chain so form login attempts are throttled too. Windows are
// kept per client address: getRemoteAddr() is the peer, or, behind a trusted proxy, the client
// address that Tomcat's RemoteIpValve took from X-Forwarded-For (server.tomcat.remoteip.*).
@Order(Ordered.HIGHEST_PRECEDENCE)
@Component
public class PublicEndpointRateLimitFilter extends OncePerRequestFilter {
    private static final String REGISTER_PATH = "/public/user/register";
    private static final String LOGIN_PATH = "/login";
    private static final String MFA_LOGIN_PATH = "/login/mfa";
    private static final String RESET_PATH_SUFFIX = "/reset-password";
    private static final String RESET_PAGE_PATH = "/password-reset";
    private static final String EMAIL_VERIFICATION_PATH = "/public/email-verification";

    private final RateLimitProperties properties;
    private final Map<String, RequestWindow> windows = new ConcurrentHashMap<>();

    public PublicEndpointRateLimitFilter(RateLimitProperties properties) {
        this.properties = properties;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        String endpoint = endpointKey(request);
        if (endpoint != null && !allow(request.getRemoteAddr() + endpoint)) {
            response.setStatus(429);
            response.setHeader("Retry-After", Long.toString(retryAfterSeconds()));
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            response.getWriter().write("{\"error\":\"Too many requests\"}");
            return;
        }

        filterChain.doFilter(request, response);
    }

    private String endpointKey(HttpServletRequest request) {
        // Decoded and without the context path, as the controllers match it: "/%6Cogin" is "/login"
        String path = UrlPathHelper.defaultInstance.getPathWithinApplication(request);
        if (REGISTER_PATH.equals(path) && "POST".equalsIgnoreCase(request.getMethod())) {
            return ":register";
        }
        if (LOGIN_PATH.equals(path) && "POST".equalsIgnoreCase(request.getMethod())) {
            return ":login";
        }
        if (MFA_LOGIN_PATH.equals(path) && "POST".equalsIgnoreCase(request.getMethod())) {
            return ":login-mfa";
        }
        if (EMAIL_VERIFICATION_PATH.equals(path) && "POST".equalsIgnoreCase(request.getMethod())) {
            return ":email-verification";
        }
        if (path.startsWith("/public/user/")
                && path.endsWith(RESET_PATH_SUFFIX)
                // Spring answers HEAD with the GET handler, which sends the email too
                && ("GET".equalsIgnoreCase(request.getMethod())
                        || "HEAD".equalsIgnoreCase(request.getMethod()))) {
            return ":password-reset";
        }
        // The hosted form sends the same email, so it shares that allowance
        if (RESET_PAGE_PATH.equals(path) && "POST".equalsIgnoreCase(request.getMethod())) {
            return ":password-reset";
        }
        return null;
    }

    private boolean allow(String clientKey) {
        long now = System.nanoTime();
        long windowNanos = properties.getWindow().toNanos();
        RequestWindow window =
                windows.compute(
                        clientKey,
                        (key, current) -> {
                            if (current == null || now - current.startedAtNanos >= windowNanos) {
                                return new RequestWindow(now, 1);
                            }
                            current.requests++;
                            return current;
                        });
        return window.requests <= properties.getMaxRequests();
    }

    private long retryAfterSeconds() {
        Duration window = properties.getWindow();
        return Math.max(1, (window.toMillis() + 999) / 1000);
    }

    private static final class RequestWindow {
        private final long startedAtNanos;
        private int requests;

        private RequestWindow(long startedAtNanos, int requests) {
            this.startedAtNanos = startedAtNanos;
            this.requests = requests;
        }
    }
}

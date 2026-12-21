package com.akbo.auth.api.security.mfa;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.LockedException;
import org.springframework.security.authentication.event.InteractiveAuthenticationSuccessEvent;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextHolderStrategy;
import org.springframework.security.core.session.SessionRegistry;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.web.WebAttributes;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.security.web.authentication.SavedRequestAwareAuthenticationSuccessHandler;
import org.springframework.security.web.authentication.session.ChangeSessionIdAuthenticationStrategy;
import org.springframework.security.web.authentication.session.CompositeSessionAuthenticationStrategy;
import org.springframework.security.web.authentication.session.RegisterSessionAuthenticationStrategy;
import org.springframework.security.web.authentication.session.SessionAuthenticationStrategy;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.security.web.csrf.CsrfAuthenticationStrategy;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.security.web.csrf.HttpSessionCsrfTokenRepository;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;

/**
 * The second step of the hosted login: {@code GET /login/mfa} shows the code form and {@code POST
 * /login/mfa} checks the code. A right code establishes the authentication kept by the first step
 * the same way form login would (new session id, saved security context, registered login session,
 * success event) and continues to the saved request, for example a pending {@code
 * /oauth2/authorize}. Must run after the CSRF filter, which protects the POST.
 *
 * <p>The pending sign-in ends without a failure when the account's password changed since the first
 * step (password change or reset; the pending session is not in the session registry, so the
 * revocation cannot reach it) or when MFA was turned off or reset meanwhile.
 */
public class MfaLoginFilter extends OncePerRequestFilter {

    public static final String MFA_LOGIN_URL = "/login/mfa";
    static final String LOGIN_URL = "/login";
    static final String EXPIRED_URL = "/login?expired";
    static final String ERROR_URL = "/login?error";
    static final String WRONG_CODE_MESSAGE = "The code is not valid. Try again.";

    private final MfaCodeVerifier mfaCodeVerifier;
    private final UserDetailsService userDetailsService;
    private final SecurityContextRepository securityContextRepository;
    private final ApplicationEventPublisher eventPublisher;
    private final Clock clock;
    private final SessionAuthenticationStrategy sessionStrategy;
    private final AuthenticationSuccessHandler successHandler;
    private final SecurityContextHolderStrategy securityContextHolderStrategy =
            SecurityContextHolder.getContextHolderStrategy();

    public MfaLoginFilter(
            final MfaCodeVerifier mfaCodeVerifier,
            final UserDetailsService userDetailsService,
            final SessionRegistry sessionRegistry,
            final SecurityContextRepository securityContextRepository,
            final ApplicationEventPublisher eventPublisher,
            final Clock clock) {
        this.mfaCodeVerifier = mfaCodeVerifier;
        this.userDetailsService = userDetailsService;
        this.securityContextRepository = securityContextRepository;
        this.eventPublisher = eventPublisher;
        this.clock = clock;
        // What form login applies on success, with the chain's session registry and the default
        // session CSRF token repository
        this.sessionStrategy =
                new CompositeSessionAuthenticationStrategy(
                        List.of(
                                new ChangeSessionIdAuthenticationStrategy(),
                                new RegisterSessionAuthenticationStrategy(sessionRegistry),
                                new CsrfAuthenticationStrategy(
                                        new HttpSessionCsrfTokenRepository())));
        // Only the saved request or "/", never a target taken from the request
        final SavedRequestAwareAuthenticationSuccessHandler handler =
                new SavedRequestAwareAuthenticationSuccessHandler();
        handler.setRequestCache(new HttpSessionRequestCache());
        this.successHandler = handler;
    }

    /**
     * Ends the first step for an account with MFA: keeps {@code authentication} pending in a
     * session with a new id and sends the browser to the code form.
     */
    public void startSecondStep(
            final HttpServletRequest request,
            final HttpServletResponse response,
            final Authentication authentication)
            throws IOException {
        if (request.getSession(false) != null) {
            request.changeSessionId();
        }
        request.getSession(true)
                .setAttribute(
                        PendingMfaLogin.SESSION_ATTRIBUTE,
                        new PendingMfaLogin(
                                authentication.getName(),
                                authentication,
                                clock.instant(),
                                loadAccount(authentication.getName())
                                        .map(MfaLoginFilter::credentialsFingerprint)
                                        .orElse(null)));
        response.sendRedirect(request.getContextPath() + MFA_LOGIN_URL);
    }

    @Override
    protected boolean shouldNotFilter(final HttpServletRequest request) {
        final String path = request.getRequestURI().substring(request.getContextPath().length());
        return !MFA_LOGIN_URL.equals(path);
    }

    @Override
    protected void doFilterInternal(
            final HttpServletRequest request,
            final HttpServletResponse response,
            final FilterChain filterChain)
            throws ServletException, IOException {
        final boolean post = "POST".equalsIgnoreCase(request.getMethod());
        if (!post && !"GET".equalsIgnoreCase(request.getMethod())) {
            response.sendError(HttpServletResponse.SC_METHOD_NOT_ALLOWED);
            return;
        }
        final HttpSession session = request.getSession(false);
        final PendingMfaLogin pending =
                session == null
                        ? null
                        : (PendingMfaLogin) session.getAttribute(PendingMfaLogin.SESSION_ATTRIBUTE);
        if (pending == null) {
            redirect(request, response, LOGIN_URL);
            return;
        }
        if (pending.isExpired(clock.instant())) {
            session.removeAttribute(PendingMfaLogin.SESSION_ATTRIBUTE);
            redirect(request, response, EXPIRED_URL);
            return;
        }
        final Optional<UserDetails> account = loadAccount(pending.username());
        if (account.isEmpty()
                || pending.credentialsFingerprint() == null
                || !pending.credentialsFingerprint()
                        .equals(credentialsFingerprint(account.get()))) {
            // The password changed (or the account went) since the first step: sign in again
            session.removeAttribute(PendingMfaLogin.SESSION_ATTRIBUTE);
            redirect(request, response, EXPIRED_URL);
            return;
        }
        if (!mfaCodeVerifier.isRequired(pending.username())) {
            // MFA was turned off or reset meanwhile: no code can be right, and none is needed
            session.removeAttribute(PendingMfaLogin.SESSION_ATTRIBUTE);
            redirect(request, response, LOGIN_URL);
            return;
        }
        if (!post) {
            render(request, response, HttpServletResponse.SC_OK, null);
            return;
        }
        if (!canSignIn(account.get())) {
            endLocked(request, response, session);
            return;
        }
        if (mfaCodeVerifier.verify(pending.authentication(), request.getParameter("code"))) {
            session.removeAttribute(PendingMfaLogin.SESSION_ATTRIBUTE);
            complete(request, response, pending.authentication());
            return;
        }
        // The wrong code may have locked the account
        if (!loadAccount(pending.username()).map(MfaLoginFilter::canSignIn).orElse(false)) {
            endLocked(request, response, session);
            return;
        }
        render(request, response, HttpServletResponse.SC_UNAUTHORIZED, WRONG_CODE_MESSAGE);
    }

    private void complete(
            final HttpServletRequest request,
            final HttpServletResponse response,
            final Authentication authentication)
            throws IOException, ServletException {
        sessionStrategy.onAuthentication(authentication, request, response);
        final SecurityContext context = securityContextHolderStrategy.createEmptyContext();
        context.setAuthentication(authentication);
        securityContextHolderStrategy.setContext(context);
        securityContextRepository.saveContext(context, request, response);
        eventPublisher.publishEvent(
                new InteractiveAuthenticationSuccessEvent(authentication, getClass()));
        successHandler.onAuthenticationSuccess(request, response, authentication);
    }

    private Optional<UserDetails> loadAccount(final String username) {
        try {
            return Optional.ofNullable(userDetailsService.loadUserByUsername(username));
        } catch (UsernameNotFoundException ex) {
            return Optional.empty();
        }
    }

    private static boolean canSignIn(final UserDetails account) {
        return account.isEnabled()
                && account.isAccountNonLocked()
                && account.isAccountNonExpired()
                && account.isCredentialsNonExpired();
    }

    /** SHA-256 of the stored password hash, so the session never holds the hash itself. */
    static String credentialsFingerprint(final UserDetails account) {
        final String password = account.getPassword() == null ? "" : account.getPassword();
        try {
            return HexFormat.of()
                    .formatHex(
                            MessageDigest.getInstance("SHA-256")
                                    .digest(password.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }

    private void endLocked(
            final HttpServletRequest request,
            final HttpServletResponse response,
            final HttpSession session)
            throws IOException {
        session.removeAttribute(PendingMfaLogin.SESSION_ATTRIBUTE);
        // Shown by the login page on /login?error
        session.setAttribute(
                WebAttributes.AUTHENTICATION_EXCEPTION,
                new LockedException("User account is locked"));
        redirect(request, response, ERROR_URL);
    }

    private static void redirect(
            final HttpServletRequest request, final HttpServletResponse response, final String url)
            throws IOException {
        response.sendRedirect(request.getContextPath() + url);
    }

    private static void render(
            final HttpServletRequest request,
            final HttpServletResponse response,
            final int status,
            final String error)
            throws IOException {
        final CsrfToken csrfToken = (CsrfToken) request.getAttribute(CsrfToken.class.getName());
        final String html = MfaLoginPage.render(request.getContextPath(), csrfToken, error);
        response.setStatus(status);
        response.setHeader("Cache-Control", "no-store");
        response.setContentType(MediaType.TEXT_HTML_VALUE);
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.getWriter().write(html);
    }
}

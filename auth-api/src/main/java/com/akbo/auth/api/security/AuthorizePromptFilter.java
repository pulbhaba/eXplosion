package com.akbo.auth.api.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.session.SessionInformation;
import org.springframework.security.core.session.SessionRegistry;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.util.StringUtils;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.UriComponentsBuilder;
import org.springframework.web.util.UriUtils;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.StringJoiner;
import java.util.stream.Collectors;

/**
 * Applies the OpenID Connect {@code prompt} and {@code max_age} request parameters to the
 * authorization endpoint for every client, OIDC scope or not.
 *
 * <ul>
 *   <li>{@code prompt=login}, or {@code max_age=0}: the hosted login session is ended and the
 *       browser is sent to the login page. The authorization request is saved without {@code
 *       prompt} and {@code max_age}, so once the user signs in it continues (same {@code state},
 *       {@code redirect_uri} and PKCE challenge) without forcing another login.
 *   <li>{@code prompt=none} without a usable login session: {@code login_required} is returned to
 *       the client's redirect URI instead of showing the login page. {@code none} combined with
 *       another value is an {@code invalid_request}.
 * </ul>
 *
 * Only requests from a registered client with a registered redirect URI are handled; anything else
 * is left to the authorization endpoint, which reports the error without redirecting. Other {@code
 * max_age} values and the {@code consent} and {@code select_account} prompts are not enforced.
 */
public class AuthorizePromptFilter extends OncePerRequestFilter {

    static final String PROMPT = "prompt";
    static final String MAX_AGE = "max_age";
    private static final String LOGIN = "login";
    private static final String NONE = "none";
    private static final String LOGIN_REQUIRED = "login_required";
    private static final Set<String> STRIPPED = Set.of(PROMPT, MAX_AGE);

    private final RegisteredClientRepository registeredClientRepository;
    private final SessionRegistry sessionRegistry;
    private final String authorizationEndpoint;
    private final String loginUrl;
    private final RequestCache requestCache = new HttpSessionRequestCache();

    public AuthorizePromptFilter(
            final RegisteredClientRepository registeredClientRepository,
            final SessionRegistry sessionRegistry,
            final String authorizationEndpoint,
            final String loginUrl) {
        this.registeredClientRepository = registeredClientRepository;
        this.sessionRegistry = sessionRegistry;
        this.authorizationEndpoint = authorizationEndpoint;
        this.loginUrl = loginUrl;
    }

    @Override
    protected boolean shouldNotFilter(final HttpServletRequest request) {
        final String path = request.getRequestURI().substring(request.getContextPath().length());
        if (!authorizationEndpoint.equals(path)) {
            return true;
        }
        final boolean get = "GET".equals(request.getMethod());
        // A POST without response_type is a consent submission, not an authorization request
        return !(get || "POST".equals(request.getMethod()))
                || !StringUtils.hasText(
                        parameters(request).getFirst(OAuth2ParameterNames.RESPONSE_TYPE));
    }

    @Override
    protected void doFilterInternal(
            final HttpServletRequest request,
            final HttpServletResponse response,
            final FilterChain filterChain)
            throws ServletException, IOException {
        final MultiValueMap<String, String> parameters = parameters(request);
        final Set<String> prompts = prompts(parameters);
        final boolean forceLogin = prompts.contains(LOGIN) || "0".equals(maxAge(parameters));
        final boolean silentOnly = prompts.contains(NONE);
        if (!forceLogin && !silentOnly) {
            filterChain.doFilter(request, response);
            return;
        }

        final String redirectUri = registeredRedirectUri(parameters);
        if (redirectUri == null) {
            // Unknown client or redirect URI: the authorization endpoint reports the error
            filterChain.doFilter(request, response);
            return;
        }

        if (silentOnly && prompts.size() > 1) {
            sendError(response, redirectUri, OAuth2ErrorCodes.INVALID_REQUEST, parameters);
        } else if (silentOnly) {
            if (hasLoginSession(request)) {
                filterChain.doFilter(request, response);
            } else {
                sendError(response, redirectUri, LOGIN_REQUIRED, parameters);
            }
        } else {
            forceLogin(request, response, parameters);
        }
    }

    /**
     * Ends the hosted login session and sends the browser to the login page, with the authorization
     * request (minus {@code prompt} and {@code max_age}) saved in a new session for the login
     * success handler to resume.
     */
    private void forceLogin(
            final HttpServletRequest request,
            final HttpServletResponse response,
            final MultiValueMap<String, String> parameters)
            throws IOException {
        final HttpSession existing = request.getSession(false);
        if (existing != null) {
            sessionRegistry.removeSessionInformation(existing.getId());
            existing.invalidate();
        }
        SecurityContextHolder.clearContext();

        final MultiValueMap<String, String> resumed = new LinkedMultiValueMap<>(parameters);
        STRIPPED.forEach(resumed::remove);
        requestCache.saveRequest(new ResumedAuthorizationRequest(request, resumed), response);
        response.sendRedirect(request.getContextPath() + loginUrl);
    }

    private boolean hasLoginSession(final HttpServletRequest request) {
        final Authentication authentication =
                SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null
                || !authentication.isAuthenticated()
                || authentication instanceof AnonymousAuthenticationToken) {
            return false;
        }
        final HttpSession session = request.getSession(false);
        if (session == null) {
            return false;
        }
        final SessionInformation information =
                sessionRegistry.getSessionInformation(session.getId());
        return information == null || !information.isExpired();
    }

    private String registeredRedirectUri(final MultiValueMap<String, String> parameters) {
        final String clientId = parameters.getFirst(OAuth2ParameterNames.CLIENT_ID);
        if (!StringUtils.hasText(clientId)
                || parameters.get(OAuth2ParameterNames.CLIENT_ID).size() != 1) {
            return null;
        }
        final RegisteredClient client = registeredClientRepository.findByClientId(clientId);
        if (client == null) {
            return null;
        }
        final List<String> requested = parameters.get(OAuth2ParameterNames.REDIRECT_URI);
        if (requested == null || requested.isEmpty()) {
            return client.getRedirectUris().size() == 1
                    ? client.getRedirectUris().iterator().next()
                    : null;
        }
        if (requested.size() != 1 || !client.getRedirectUris().contains(requested.get(0))) {
            return null;
        }
        return requested.get(0);
    }

    private static void sendError(
            final HttpServletResponse response,
            final String redirectUri,
            final String errorCode,
            final MultiValueMap<String, String> parameters)
            throws IOException {
        final UriComponentsBuilder uri =
                UriComponentsBuilder.fromUriString(redirectUri)
                        .queryParam(OAuth2ParameterNames.ERROR, errorCode);
        final String state = parameters.getFirst(OAuth2ParameterNames.STATE);
        if (StringUtils.hasText(state)) {
            uri.queryParam(
                    OAuth2ParameterNames.STATE, UriUtils.encode(state, StandardCharsets.UTF_8));
        }
        response.sendRedirect(uri.build(true).toUriString());
    }

    private static Set<String> prompts(final MultiValueMap<String, String> parameters) {
        final String prompt = parameters.getFirst(PROMPT);
        if (!StringUtils.hasText(prompt)) {
            return Set.of();
        }
        return Arrays.stream(prompt.trim().split("\\s+")).collect(Collectors.toSet());
    }

    private static String maxAge(final MultiValueMap<String, String> parameters) {
        final String maxAge = parameters.getFirst(MAX_AGE);
        return maxAge == null ? null : maxAge.trim();
    }

    /**
     * Like the authorization endpoint, a GET request's parameters are taken from the query string
     * only, not from a form body.
     */
    private static MultiValueMap<String, String> parameters(final HttpServletRequest request) {
        final MultiValueMap<String, String> parameters = new LinkedMultiValueMap<>();
        final boolean get = "GET".equals(request.getMethod());
        final String query = request.getQueryString() == null ? "" : request.getQueryString();
        request.getParameterMap()
                .forEach(
                        (name, values) -> {
                            if (!get || query.contains(name)) {
                                for (final String value : values) {
                                    parameters.add(name, value == null ? "" : value);
                                }
                            }
                        });
        return parameters;
    }

    /**
     * The authorization request as it should be resumed after login: a GET whose query string and
     * parameters omit {@code prompt} and {@code max_age}.
     */
    private static final class ResumedAuthorizationRequest extends HttpServletRequestWrapper {

        private final Map<String, String[]> parameters;
        private final String queryString;

        ResumedAuthorizationRequest(
                final HttpServletRequest request, final MultiValueMap<String, String> parameters) {
            super(request);
            final Map<String, String[]> map = new LinkedHashMap<>();
            parameters.forEach((name, values) -> map.put(name, values.toArray(String[]::new)));
            this.parameters = Collections.unmodifiableMap(map);
            final StringJoiner query = new StringJoiner("&");
            parameters.forEach(
                    (name, values) ->
                            values.forEach(value -> query.add(encode(name) + "=" + encode(value))));
            this.queryString = parameters.isEmpty() ? null : query.toString();
        }

        /** Percent-encodes everything but unreserved characters; a space becomes {@code %20}. */
        private static String encode(final String value) {
            return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
        }

        @Override
        public String getMethod() {
            return "GET";
        }

        @Override
        public String getQueryString() {
            return queryString;
        }

        @Override
        public String getParameter(final String name) {
            final String[] values = parameters.get(name);
            return values == null || values.length == 0 ? null : values[0];
        }

        @Override
        public Map<String, String[]> getParameterMap() {
            return parameters;
        }

        @Override
        public Enumeration<String> getParameterNames() {
            return Collections.enumeration(parameters.keySet());
        }

        @Override
        public String[] getParameterValues(final String name) {
            return parameters.get(name);
        }
    }
}

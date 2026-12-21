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
import org.springframework.web.util.UriComponents;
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
 *   <li>{@code prompt=login}, or {@code max_age=0}: a signed-in hosted login session is ended (a
 *       session nobody is signed in to is kept) and the browser is sent to the login page. The
 *       authorization request is saved without {@code prompt} and {@code max_age}, so once the user
 *       signs in it continues (same {@code state}, {@code redirect_uri} and PKCE challenge) without
 *       forcing another login.
 *   <li>{@code prompt=none} without a usable login session: {@code login_required} is returned to
 *       the client's redirect URI instead of showing the login page. {@code prompt=none} with
 *       {@code max_age=0} also returns {@code login_required}, since it asks for a fresh login that
 *       cannot be shown. {@code none} combined with another prompt value, or a repeated {@code
 *       prompt} or {@code max_age}, is an {@code invalid_request}.
 * </ul>
 *
 * Only requests from a registered client with a registered redirect URI (a registered loopback IP
 * literal URI matches on any port) are handled; anything else is left to the authorization
 * endpoint, which reports the error without redirecting. Prompt values are case-sensitive; unknown
 * values (including {@code consent}, {@code select_account} and upper-case spellings) are ignored,
 * and {@code max_age} values other than {@code 0} are not enforced.
 *
 * <p>Parameters are read as the authorization endpoint reads them: for GET from the query string,
 * for POST from the form body excluding keys that appear in the query string. A POST that carries
 * the same parameter in both the query string and the body is rejected with {@code 400}.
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
                || !StringUtils.hasText(request.getParameter(OAuth2ParameterNames.RESPONSE_TYPE));
    }

    @Override
    protected void doFilterInternal(
            final HttpServletRequest request,
            final HttpServletResponse response,
            final FilterChain filterChain)
            throws ServletException, IOException {
        final AuthorizationParameters read = parameters(request);
        if (read.conflicting()) {
            // RFC 6749 section 3.1: parameters must not be included more than once
            response.sendError(
                    HttpServletResponse.SC_BAD_REQUEST, OAuth2ErrorCodes.INVALID_REQUEST);
            return;
        }
        final MultiValueMap<String, String> parameters = read.values();
        if (!StringUtils.hasText(parameters.getFirst(OAuth2ParameterNames.RESPONSE_TYPE))) {
            // Not an authorization request as the endpoint reads it (e.g. a consent submission)
            filterChain.doFilter(request, response);
            return;
        }
        final boolean repeated = count(parameters, PROMPT) > 1 || count(parameters, MAX_AGE) > 1;
        final Set<String> prompts = prompts(parameters);
        final boolean forceLogin = prompts.contains(LOGIN) || "0".equals(maxAge(parameters));
        final boolean silentOnly = prompts.contains(NONE);
        if (!forceLogin && !silentOnly && !repeated) {
            filterChain.doFilter(request, response);
            return;
        }

        final String redirectUri = registeredRedirectUri(parameters);
        if (redirectUri == null) {
            // Unknown client or redirect URI: the authorization endpoint reports the error
            filterChain.doFilter(request, response);
            return;
        }

        if (repeated || (silentOnly && prompts.size() > 1)) {
            sendError(response, redirectUri, OAuth2ErrorCodes.INVALID_REQUEST, parameters);
        } else if (silentOnly && forceLogin) {
            // max_age=0 asks for a fresh login, which prompt=none forbids showing
            sendError(response, redirectUri, LOGIN_REQUIRED, parameters);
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
     * Ends a signed-in hosted login session and sends the browser to the login page, with the
     * authorization request (minus {@code prompt} and {@code max_age}) saved for the login success
     * handler to resume. A session nobody is signed in to is kept, so other state in it (another
     * tab's saved request, a social-login request) survives.
     */
    private void forceLogin(
            final HttpServletRequest request,
            final HttpServletResponse response,
            final MultiValueMap<String, String> parameters)
            throws IOException {
        final HttpSession existing = request.getSession(false);
        if (existing != null && isSignedIn()) {
            sessionRegistry.removeSessionInformation(existing.getId());
            existing.invalidate();
        }
        SecurityContextHolder.clearContext();

        final MultiValueMap<String, String> resumed = new LinkedMultiValueMap<>(parameters);
        STRIPPED.forEach(resumed::remove);
        requestCache.saveRequest(new ResumedAuthorizationRequest(request, resumed), response);
        response.sendRedirect(request.getContextPath() + loginUrl);
    }

    private static boolean isSignedIn() {
        final Authentication authentication =
                SecurityContextHolder.getContext().getAuthentication();
        return authentication != null
                && authentication.isAuthenticated()
                && !(authentication instanceof AnonymousAuthenticationToken);
    }

    private boolean hasLoginSession(final HttpServletRequest request) {
        if (!isSignedIn()) {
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
        if (requested.size() != 1) {
            return null;
        }
        final String redirectUri = requested.get(0);
        // Redirect only to the registered value itself, or to a registered loopback IP literal
        // URI on another port (RFC 8252 section 7.3), as the authorization endpoint accepts it
        return client.getRedirectUris().stream()
                .filter(
                        registered ->
                                registered.equals(redirectUri)
                                        || matchesLoopbackIgnoringPort(registered, redirectUri))
                .findFirst()
                .map(registered -> redirectUri)
                .orElse(null);
    }

    private static boolean matchesLoopbackIgnoringPort(
            final String registered, final String requested) {
        final UriComponents requestedUri;
        try {
            requestedUri = UriComponentsBuilder.fromUriString(requested).build();
        } catch (final IllegalArgumentException ex) {
            return false;
        }
        if (requestedUri.getFragment() != null || !isLoopbackAddress(requestedUri.getHost())) {
            return false;
        }
        try {
            final UriComponentsBuilder registeredUri =
                    UriComponentsBuilder.fromUriString(registered);
            registeredUri.port(requestedUri.getPort());
            return registeredUri.build().toString().equals(requestedUri.toString());
        } catch (final IllegalArgumentException ex) {
            return false;
        }
    }

    private static boolean isLoopbackAddress(final String host) {
        if (!StringUtils.hasText(host)) {
            return false;
        }
        if ("[0:0:0:0:0:0:0:1]".equals(host) || "[::1]".equals(host)) {
            return true;
        }
        final String[] octets = host.split("\\.", -1);
        if (octets.length != 4) {
            return false;
        }
        for (final String octet : octets) {
            if (!octet.matches("\\d{1,3}") || Integer.parseInt(octet) > 255) {
                return false;
            }
        }
        return "127".equals(octets[0]);
    }

    private static int count(final MultiValueMap<String, String> parameters, final String name) {
        final List<String> values = parameters.get(name);
        return values == null ? 0 : values.size();
    }

    private static void sendError(
            final HttpServletResponse response,
            final String redirectUri,
            final String errorCode,
            final MultiValueMap<String, String> parameters)
            throws IOException {
        // The target is the registered redirect URI; request values only follow it, encoded, in
        // the query
        final StringBuilder location =
                new StringBuilder(redirectUri)
                        .append(redirectUri.contains("?") ? '&' : '?')
                        .append(OAuth2ParameterNames.ERROR)
                        .append('=')
                        .append(errorCode);
        final String state = parameters.getFirst(OAuth2ParameterNames.STATE);
        if (StringUtils.hasText(state)) {
            location.append('&')
                    .append(OAuth2ParameterNames.STATE)
                    .append('=')
                    .append(UriUtils.encode(state, StandardCharsets.UTF_8));
        }
        response.sendRedirect(location.toString());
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

    /** The parameters the authorization endpoint would read, and whether a POST repeats one. */
    private record AuthorizationParameters(
            MultiValueMap<String, String> values, boolean conflicting) {}

    /**
     * Reads the parameters as the authorization endpoint does: a GET's from the query string, a
     * POST's from the form body without the keys that appear in the query string. A POST key that
     * has values in both places is a conflict.
     */
    private static AuthorizationParameters parameters(final HttpServletRequest request) {
        final MultiValueMap<String, String> parameters = new LinkedMultiValueMap<>();
        final boolean get = "GET".equals(request.getMethod());
        final String query = request.getQueryString() == null ? "" : request.getQueryString();
        final MultiValueMap<String, String> queryValues =
                get ? new LinkedMultiValueMap<>() : queryParameters(query);
        boolean conflicting = false;
        for (final Map.Entry<String, String[]> entry : request.getParameterMap().entrySet()) {
            final String name = entry.getKey();
            final String[] values = entry.getValue();
            final boolean inQuery = query.contains(name);
            if (get ? inQuery : !inQuery) {
                for (final String value : values) {
                    parameters.add(name, value == null ? "" : value);
                }
            } else if (!get && values.length > count(queryValues, name)) {
                conflicting = true;
            }
        }
        return new AuthorizationParameters(parameters, conflicting);
    }

    private static MultiValueMap<String, String> queryParameters(final String query) {
        final MultiValueMap<String, String> values = new LinkedMultiValueMap<>();
        for (final String pair : query.split("&")) {
            if (pair.isEmpty()) {
                continue;
            }
            final int equals = pair.indexOf('=');
            final String name = equals < 0 ? pair : pair.substring(0, equals);
            values.add(
                    UriUtils.decode(name.replace("+", " "), StandardCharsets.UTF_8),
                    equals < 0 ? "" : pair.substring(equals + 1));
        }
        return values;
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

package com.akbo.auth.api.oauth;

import static com.akbo.auth.api.support.MockMvcSessionSupport.storedAttribute;
import static com.akbo.auth.api.support.MockMvcSessionSupport.storedId;
import static com.akbo.auth.api.support.MockMvcSessionSupport.storedSession;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;
import com.akbo.auth.api.service.UserService;
import com.akbo.auth.dto.Role;
import com.akbo.auth.dto.UserDto;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.session.jdbc.JdbcIndexedSessionRepository;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.springframework.util.MultiValueMap;
import org.springframework.web.util.UriComponentsBuilder;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * {@code prompt} and {@code max_age} on the authorization endpoint: forced re-login so a user can
 * switch accounts after signing out of an app whose browser keeps the hosted login session, and
 * {@code prompt=none} for silent checks.
 */
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.MOCK,
        classes = com.akbo.auth.api.AuthApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(locations = "classpath:application-test.properties")
@DirtiesContext
class AuthorizePromptIntegrationTest {

    private static final String CLIENT_ID = "albedo-mobile";
    private static final String REDIRECT_URI = "org.akbo.albedo.novels:/oauth2redirect";
    private static final String PASSWORD = "PromptPassword1!";
    private static final String VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private static final AtomicInteger ADDRESSES = new AtomicInteger();

    @Autowired MockMvc mockMvc;
    @Autowired UserService userService;
    @Autowired ObjectMapper objectMapper;
    @Autowired JwtDecoder jwtDecoder;
    @Autowired org.springframework.security.core.session.SessionRegistry sessionRegistry;
    @Autowired JdbcIndexedSessionRepository sessionRepository;

    @BeforeEach
    void createUsers() {
        createAccount("prompt-first");
        createAccount("prompt-second");
    }

    @Test
    void promptLogin_withLoginSession_endsSessionAndShowsLoginPage() throws Exception {
        MockHttpSession session = login(null, "prompt-first");

        MvcResult result =
                mockMvc.perform(authorize(Map.of("prompt", "login")).session(session))
                        .andExpect(status().is3xxRedirection())
                        .andExpect(redirectedUrl("/login"))
                        .andReturn();

        assertThat(session.isInvalid(), is(true));
        MockHttpSession fresh = (MockHttpSession) result.getRequest().getSession(false);
        assertThat(fresh, notNullValue());
        assertThat(fresh.getId(), not(equalTo(session.getId())));
        // The new session is not signed in
        assertThat(storedId(fresh), notNullValue());
        assertThat(
                storedAttribute(sessionRepository, fresh, "SPRING_SECURITY_CONTEXT"), nullValue());
    }

    @Test
    void promptLogin_afterSigningInAsAnotherUser_issuesCodeWithOriginalStateWithoutLoop()
            throws Exception {
        MockHttpSession firstUser = login(null, "prompt-first");

        MvcResult forced =
                mockMvc.perform(
                                authorize(Map.of("prompt", "login", "state", "switch-1"))
                                        .session(firstUser))
                        .andExpect(redirectedUrl("/login"))
                        .andReturn();
        MockHttpSession session = (MockHttpSession) forced.getRequest().getSession(false);

        // Signing in resumes the original request, without prompt
        String resumed = loginAndGetRedirect(session, "prompt-second");
        assertThat(resumed, containsString("/oauth2/authorize?"));
        assertThat(resumed, not(containsString("prompt")));
        assertThat(resumed, containsString("state=switch-1"));

        MvcResult result =
                mockMvc.perform(get(URI.create(resumed)).session(session))
                        .andExpect(status().is3xxRedirection())
                        .andReturn();
        String location = result.getResponse().getRedirectedUrl();
        assertThat(location, startsWith(REDIRECT_URI));
        MultiValueMap<String, String> query = query(location);
        assertThat(query.getFirst("state"), equalTo("switch-1"));
        assertThat(session.isInvalid(), is(false));

        Map<String, Object> tokens = exchange(query.getFirst("code"));
        assertThat(
                jwtDecoder.decode((String) tokens.get("access_token")).getSubject(),
                equalTo("prompt-second"));
    }

    @Test
    void promptLogin_withoutLoginSession_resumesAfterLogin() throws Exception {
        MvcResult forced =
                mockMvc.perform(authorize(Map.of("prompt", "login")).accept(MediaType.TEXT_HTML))
                        .andExpect(redirectedUrl("/login"))
                        .andReturn();
        MockHttpSession session = (MockHttpSession) forced.getRequest().getSession(false);

        String resumed = loginAndGetRedirect(session, "prompt-first");
        assertThat(resumed, not(containsString("prompt")));

        String location =
                mockMvc.perform(get(URI.create(resumed)).session(session))
                        .andReturn()
                        .getResponse()
                        .getRedirectedUrl();
        assertThat(location, startsWith(REDIRECT_URI));
        assertThat(query(location).getFirst("code"), notNullValue());
    }

    @Test
    void maxAgeZero_isTreatedAsPromptLogin() throws Exception {
        MockHttpSession firstUser = login(null, "prompt-first");

        MvcResult forced =
                mockMvc.perform(authorize(Map.of("max_age", "0")).session(firstUser))
                        .andExpect(redirectedUrl("/login"))
                        .andReturn();
        assertThat(firstUser.isInvalid(), is(true));
        MockHttpSession session = (MockHttpSession) forced.getRequest().getSession(false);

        String resumed = loginAndGetRedirect(session, "prompt-second");
        assertThat(resumed, not(containsString("max_age")));
        String location =
                mockMvc.perform(get(URI.create(resumed)).session(session))
                        .andReturn()
                        .getResponse()
                        .getRedirectedUrl();
        assertThat(location, startsWith(REDIRECT_URI));
        assertThat(query(location).getFirst("code"), notNullValue());
    }

    @Test
    void withoutPrompt_existingLoginSessionIssuesCodeSilently() throws Exception {
        MockHttpSession session = login(null, "prompt-first");

        for (Map<String, String> extra :
                java.util.List.of(Map.<String, String>of(), Map.of("max_age", "3600"))) {
            String location =
                    mockMvc.perform(authorize(extra).session(session))
                            .andExpect(status().is3xxRedirection())
                            .andReturn()
                            .getResponse()
                            .getRedirectedUrl();
            assertThat(location, startsWith(REDIRECT_URI));
            assertThat(query(location).getFirst("code"), notNullValue());
        }
        assertThat(session.isInvalid(), is(false));
    }

    @Test
    void promptNone_withoutLoginSession_returnsLoginRequired() throws Exception {
        String location =
                mockMvc.perform(
                                authorize(Map.of("prompt", "none", "state", "a b&c"))
                                        .accept(MediaType.TEXT_HTML))
                        .andExpect(status().is3xxRedirection())
                        .andReturn()
                        .getResponse()
                        .getRedirectedUrl();

        assertThat(location, startsWith(REDIRECT_URI + "?"));
        MultiValueMap<String, String> query = query(location);
        assertThat(query.getFirst("error"), equalTo("login_required"));
        assertThat(
                org.springframework.web.util.UriUtils.decode(
                        query.getFirst("state"), StandardCharsets.UTF_8),
                equalTo("a b&c"));
        assertThat(query.getFirst("code"), nullValue());
    }

    @Test
    void promptNone_withLoginSession_issuesCode() throws Exception {
        MockHttpSession session = login(null, "prompt-first");

        String location =
                mockMvc.perform(authorize(Map.of("prompt", "none")).session(session))
                        .andReturn()
                        .getResponse()
                        .getRedirectedUrl();

        assertThat(location, startsWith(REDIRECT_URI));
        assertThat(query(location).getFirst("code"), notNullValue());
    }

    @Test
    void promptNone_combinedWithLogin_isInvalidRequest() throws Exception {
        MockHttpSession session = login(null, "prompt-first");

        String location =
                mockMvc.perform(authorize(Map.of("prompt", "none login")).session(session))
                        .andReturn()
                        .getResponse()
                        .getRedirectedUrl();

        assertThat(query(location).getFirst("error"), equalTo("invalid_request"));
        assertThat(session.isInvalid(), is(false));
    }

    @Test
    void promptLogin_withUnregisteredRedirectUri_keepsSessionAndDoesNotRedirect() throws Exception {
        MockHttpSession session = login(null, "prompt-first");

        MvcResult result =
                mockMvc.perform(
                                authorize(
                                                Map.of(
                                                        "prompt",
                                                        "login",
                                                        "redirect_uri",
                                                        "https://evil.example/cb"))
                                        .session(session))
                        .andReturn();

        assertThat(result.getResponse().getStatus(), is(400));
        assertThat(result.getResponse().getRedirectedUrl(), nullValue());
        assertThat(session.isInvalid(), is(false));
    }

    @Test
    void promptNoneWithMaxAgeZero_withLoginSession_returnsLoginRequired() throws Exception {
        MockHttpSession session = login(null, "prompt-first");

        String location =
                redirectOf(authorize(Map.of("prompt", "none", "max_age", "0")).session(session));

        assertThat(location, startsWith(REDIRECT_URI));
        assertThat(query(location).getFirst("error"), equalTo("login_required"));
        assertThat(query(location).getFirst("code"), nullValue());
        assertThat(session.isInvalid(), is(false));
    }

    @Test
    void promptLogin_withSessionNobodyIsSignedInTo_keepsSessionState() throws Exception {
        MockHttpSession session =
                storedSession(sessionRepository, Map.of("other-in-flight-state", "kept"));

        mockMvc.perform(authorize(Map.of("prompt", "login", "state", "keep")).session(session))
                .andExpect(redirectedUrl("/login"));

        assertThat(session.isInvalid(), is(false));
        assertThat(
                storedAttribute(sessionRepository, session, "other-in-flight-state"),
                equalTo("kept"));
        String resumed = loginAndGetRedirect(session, "prompt-first");
        assertThat(resumed, not(containsString("prompt")));
        String location = redirectOf(get(URI.create(resumed)).session(session));
        assertThat(query(location).getFirst("state"), equalTo("keep"));
        assertThat(query(location).getFirst("code"), notNullValue());
    }

    @Test
    void promptLogin_onPostAuthorizationRequest_resumesWithTheBodyParameters() throws Exception {
        MockHttpSession firstUser = login(null, "prompt-first");

        MvcResult forced =
                mockMvc.perform(authorizePost("prompt", "login").session(firstUser))
                        .andExpect(redirectedUrl("/login"))
                        .andReturn();
        assertThat(firstUser.isInvalid(), is(true));
        MockHttpSession session = (MockHttpSession) forced.getRequest().getSession(false);

        String resumed = loginAndGetRedirect(session, "prompt-second");
        assertThat(resumed, containsString("/oauth2/authorize?"));
        assertThat(resumed, not(containsString("prompt")));
        String location = redirectOf(get(URI.create(resumed)).session(session));
        assertThat(location, startsWith(REDIRECT_URI));
        assertThat(query(location).getFirst("state"), equalTo("post-state"));
        Map<String, Object> tokens = exchange(query(location).getFirst("code"));
        assertThat(
                jwtDecoder.decode((String) tokens.get("access_token")).getSubject(),
                equalTo("prompt-second"));
    }

    @Test
    void postAuthorizationRequest_withParameterInQueryAndBody_isRejected() throws Exception {
        MockHttpSession session = login(null, "prompt-first");

        MvcResult result =
                mockMvc.perform(
                                authorizePost("prompt", "login")
                                        .queryParam("state", "from-query")
                                        .session(session))
                        .andReturn();

        assertThat(result.getResponse().getStatus(), is(400));
        assertThat(result.getResponse().getRedirectedUrl(), nullValue());
        assertThat(session.isInvalid(), is(false));
    }

    @Test
    void repeatedPromptOrMaxAge_isInvalidRequest() throws Exception {
        MockHttpSession session = login(null, "prompt-first");

        for (String[] repeated :
                new String[][] {
                    {"prompt", "none", "prompt", "login"},
                    {"prompt", "login", "prompt", "login"},
                    {"max_age", "0", "max_age", "3600"}
                }) {
            String location =
                    redirectOf(
                            authorizeWith(concat(repeated, "redirect_uri", REDIRECT_URI))
                                    .session(session));
            assertThat(location, startsWith(REDIRECT_URI));
            assertThat(query(location).getFirst("error"), equalTo("invalid_request"));
            assertThat(query(location).getFirst("code"), nullValue());
        }
        assertThat(session.isInvalid(), is(false));
    }

    @Test
    void promptNone_withInvalidClientOrRedirectUri_isNotRedirected() throws Exception {
        assertNotRedirectedToClient(
                authorize(Map.of("prompt", "none", "redirect_uri", "https://evil.example/cb")));
        assertNotRedirectedToClient(
                authorizeWith(
                        "prompt",
                        "none",
                        "redirect_uri",
                        REDIRECT_URI,
                        "redirect_uri",
                        "https://evil.example/cb"));
        MockHttpServletRequestBuilder unknownClient =
                get(
                        UriComponentsBuilder.fromPath("/oauth2/authorize")
                                .queryParam("response_type", "code")
                                .queryParam("client_id", "no-such-client")
                                .queryParam("redirect_uri", "https://evil.example/cb")
                                .queryParam("prompt", "none")
                                .queryParam("state", "xyz")
                                .build()
                                .encode()
                                .toUri());
        assertNotRedirectedToClient(unknownClient);
    }

    @Test
    void promptNone_withSessionExpiredByPasswordChange_returnsLoginRequired() throws Exception {
        MockHttpSession session = login(null, "prompt-first");
        sessionRegistry.getSessionInformation(storedId(session)).expireNow();

        String location = redirectOf(authorize(Map.of("prompt", "none")).session(session));

        assertThat(location, startsWith(REDIRECT_URI));
        assertThat(query(location).getFirst("error"), equalTo("login_required"));
    }

    @Test
    void unknownAndUpperCasePromptValues_areIgnored() throws Exception {
        MockHttpSession session = login(null, "prompt-first");

        for (String prompt : new String[] {"LOGIN", "NONE", "consent", "select_account", "foo"}) {
            String location = redirectOf(authorize(Map.of("prompt", prompt)).session(session));
            assertThat(prompt, location, startsWith(REDIRECT_URI));
            assertThat(prompt, query(location).getFirst("code"), notNullValue());
        }
        assertThat(session.isInvalid(), is(false));

        // Without a session, NONE is not prompt=none: the login page is shown
        mockMvc.perform(authorize(Map.of("prompt", "NONE")).accept(MediaType.TEXT_HTML))
                .andExpect(redirectedUrlPattern("**/login"));
    }

    private static String[] concat(String[] first, String... second) {
        String[] all = java.util.Arrays.copyOf(first, first.length + second.length);
        System.arraycopy(second, 0, all, first.length, second.length);
        return all;
    }

    // --- helpers -------------------------------------------------------------------------

    private void createAccount(String username) {
        try {
            userService.loadUserByUsername(username);
            return;
        } catch (UsernameNotFoundException notYetCreated) {
            // create below
        }
        UserDto user = new UserDto();
        user.setUsername(username);
        user.setPassword(PASSWORD);
        user.setEmailAddress(username + "@example.com");
        user.setRoles(Set.of(Role.ROLE_USER));
        userService.createUser(user);
    }

    /** Signs in on a new session (when {@code session} is null) and returns it. */
    private MockHttpSession login(MockHttpSession session, String username) throws Exception {
        MvcResult result = postLogin(session, username);
        assertThat(result.getResponse().getRedirectedUrl(), equalTo("/"));
        return (MockHttpSession) result.getRequest().getSession(false);
    }

    private String loginAndGetRedirect(MockHttpSession session, String username) throws Exception {
        MvcResult result = postLogin(session, username);
        String location = result.getResponse().getRedirectedUrl();
        assertThat(location, notNullValue());
        return location;
    }

    private MvcResult postLogin(MockHttpSession session, String username) throws Exception {
        MockHttpServletRequestBuilder request =
                post("/login")
                        .with(csrf())
                        .with(remoteAddr("10.30.0." + ADDRESSES.incrementAndGet()))
                        .param("username", username)
                        .param("password", PASSWORD);
        if (session != null) {
            request.session(session);
        }
        return mockMvc.perform(request).andExpect(status().is3xxRedirection()).andReturn();
    }

    // The authorization endpoint reads the raw query string, so parameters go in the URI
    private MockHttpServletRequestBuilder authorize(Map<String, String> extra) throws Exception {
        UriComponentsBuilder uri =
                UriComponentsBuilder.fromPath("/oauth2/authorize")
                        .queryParam("response_type", "code")
                        .queryParam("client_id", CLIENT_ID)
                        .queryParam("scope", "read write")
                        .queryParam("code_challenge", challenge())
                        .queryParam("code_challenge_method", "S256");
        if (!extra.containsKey("redirect_uri")) {
            uri.queryParam("redirect_uri", REDIRECT_URI);
        }
        if (!extra.containsKey("state")) {
            uri.queryParam("state", "xyz");
        }
        extra.forEach(uri::queryParam);
        return get(uri.build().encode().toUri());
    }

    /** An authorization request with the extra parameters appended as given, repeats included. */
    private MockHttpServletRequestBuilder authorizeWith(String... namesAndValues) throws Exception {
        UriComponentsBuilder uri =
                UriComponentsBuilder.fromPath("/oauth2/authorize")
                        .queryParam("response_type", "code")
                        .queryParam("client_id", CLIENT_ID)
                        .queryParam("scope", "read write")
                        .queryParam("code_challenge", challenge())
                        .queryParam("code_challenge_method", "S256")
                        .queryParam("state", "xyz");
        for (int i = 0; i < namesAndValues.length; i += 2) {
            uri.queryParam(namesAndValues[i], namesAndValues[i + 1]);
        }
        return get(uri.build().encode().toUri());
    }

    /** A POST authorization request with its parameters in the form body. */
    private MockHttpServletRequestBuilder authorizePost(String... extraNamesAndValues)
            throws Exception {
        MockHttpServletRequestBuilder request =
                post("/oauth2/authorize")
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .param("response_type", "code")
                        .param("client_id", CLIENT_ID)
                        .param("redirect_uri", REDIRECT_URI)
                        .param("scope", "read write")
                        .param("code_challenge", challenge())
                        .param("code_challenge_method", "S256")
                        .param("state", "post-state");
        for (int i = 0; i < extraNamesAndValues.length; i += 2) {
            request.param(extraNamesAndValues[i], extraNamesAndValues[i + 1]);
        }
        return request;
    }

    private String redirectOf(MockHttpServletRequestBuilder request) throws Exception {
        return mockMvc.perform(request).andReturn().getResponse().getRedirectedUrl();
    }

    private void assertNotRedirectedToClient(MockHttpServletRequestBuilder request)
            throws Exception {
        MvcResult result = mockMvc.perform(request).andReturn();
        assertThat(result.getResponse().getStatus(), is(400));
        assertThat(result.getResponse().getRedirectedUrl(), nullValue());
    }

    private static MultiValueMap<String, String> query(String location) {
        return UriComponentsBuilder.fromUriString(location).build().getQueryParams();
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> exchange(String code) throws Exception {
        MvcResult result =
                mockMvc.perform(
                                post("/oauth2/token")
                                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                                        .accept(MediaType.APPLICATION_JSON)
                                        .param("grant_type", "authorization_code")
                                        .param("client_id", CLIENT_ID)
                                        .param("code", code)
                                        .param("redirect_uri", REDIRECT_URI)
                                        .param("code_verifier", VERIFIER))
                        .andExpect(status().isOk())
                        .andReturn();
        return objectMapper.readValue(result.getResponse().getContentAsString(), Map.class);
    }

    private static RequestPostProcessor remoteAddr(String address) {
        return request -> {
            request.setRemoteAddr(address);
            return request;
        };
    }

    private static String challenge() throws Exception {
        byte[] digest =
                MessageDigest.getInstance("SHA-256")
                        .digest(VERIFIER.getBytes(StandardCharsets.US_ASCII));
        return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
    }
}

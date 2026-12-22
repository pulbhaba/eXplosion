package com.akbo.auth.api.security;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.RequestBuilder;

/**
 * Only the configured origins may make cross-origin requests: preflights to every endpoint, and
 * requests to the bearer-token API and the rest of the application.
 */
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.MOCK,
        classes = com.akbo.auth.api.AuthApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(
        locations = "classpath:application-test.properties",
        properties = "app.auth.cors.allowed-origins=https://app.example.test")
@DirtiesContext
class CorsIntegrationTest {

    private static final String ALLOWED = "https://app.example.test";
    private static final String FOREIGN = "https://evil.example.test";

    @Autowired MockMvc mockMvc;

    @ParameterizedTest
    @ValueSource(strings = {"/oauth2/token", "/user/me", "/admin/users", "/public/user"})
    void preflight_fromAllowedOrigin_isAccepted(final String path) throws Exception {
        mockMvc.perform(preflight(path, ALLOWED))
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, ALLOWED))
                .andExpect(header().doesNotExist(HttpHeaders.ACCESS_CONTROL_ALLOW_CREDENTIALS));
    }

    @ParameterizedTest
    @ValueSource(strings = {"/oauth2/token", "/user/me", "/admin/users", "/public/user"})
    void preflight_fromOtherOrigin_isRefused(final String path) throws Exception {
        mockMvc.perform(preflight(path, FOREIGN))
                .andExpect(status().isForbidden())
                .andExpect(header().doesNotExist(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN));
    }

    @ParameterizedTest
    @ValueSource(strings = {FOREIGN, "null", "http://app.example.test"})
    void request_fromOtherOrigin_isRefusedBeforeItRuns(final String origin) throws Exception {
        mockMvc.perform(get("/user/me").header(HttpHeaders.ORIGIN, origin))
                .andExpect(status().isForbidden())
                .andExpect(header().doesNotExist(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN));
        mockMvc.perform(
                        post("/public/user/nobody/reset-password")
                                .header(HttpHeaders.ORIGIN, origin))
                .andExpect(status().isForbidden())
                .andExpect(header().doesNotExist(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN));
    }

    @Test
    void request_fromAllowedOrigin_getsTheAllowOriginHeader() throws Exception {
        // Reaches the API, which then asks for a bearer token
        mockMvc.perform(get("/user/me").header(HttpHeaders.ORIGIN, ALLOWED))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, ALLOWED));
    }

    @Test
    void tokenEndpoint_fromAllowedOrigin_getsTheAllowOriginHeader() throws Exception {
        // The request is rejected for lack of client credentials, but the CORS headers still apply
        mockMvc.perform(
                        post("/oauth2/token")
                                .header(HttpHeaders.ORIGIN, ALLOWED)
                                .param("grant_type", "client_credentials"))
                .andExpect(header().string(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, ALLOWED));
    }

    @Test
    void tokenEndpoint_fromOtherOrigin_isRefused() throws Exception {
        mockMvc.perform(
                        post("/oauth2/token")
                                .header(HttpHeaders.ORIGIN, FOREIGN)
                                .param("grant_type", "client_credentials"))
                .andExpect(status().isForbidden())
                .andExpect(header().doesNotExist(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN));
    }

    @Test
    void sameOriginRequest_isNotACorsRequest() throws Exception {
        mockMvc.perform(get("/oauth2/jwks").header(HttpHeaders.ORIGIN, "http://localhost"))
                .andExpect(status().isOk())
                .andExpect(header().doesNotExist(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN));
    }

    private static RequestBuilder preflight(final String path, final String origin) {
        return options(path)
                .header(HttpHeaders.ORIGIN, origin)
                .header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "POST")
                .header(HttpHeaders.ACCESS_CONTROL_REQUEST_HEADERS, "authorization,content-type");
    }
}

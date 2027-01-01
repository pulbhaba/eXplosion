package com.akbo.auth.api.security;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import org.hamcrest.Matchers;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/** Defaults that Spring Security 7 changed and this service keeps as they were. */
@SpringBootTest(classes = com.akbo.auth.api.AuthApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(locations = "classpath:application-test.properties")
@DirtiesContext
class FrameworkDefaultsIntegrationTest {

    @Autowired private MockMvc mockMvc;

    @Test
    void protectedResourceMetadata_isNotServed() throws Exception {
        mockMvc.perform(
                        get("/.well-known/oauth-protected-resource")
                                .accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void bearerChallenge_hasNoResourceMetadata() throws Exception {
        mockMvc.perform(get("/user/me"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, "Bearer"));
        mockMvc.perform(get("/user/me").header(HttpHeaders.AUTHORIZATION, "Bearer x"))
                .andExpect(status().isUnauthorized())
                .andExpect(
                        header().string(
                                        HttpHeaders.WWW_AUTHENTICATE,
                                        Matchers.allOf(
                                                Matchers.startsWith(
                                                        "Bearer error=\"invalid_token\""),
                                                Matchers.not(
                                                        Matchers.containsString(
                                                                "resource_metadata")),
                                                Matchers.endsWith("\""))));
    }

    @Test
    void basicChallenge_hasNoCharset() throws Exception {
        mockMvc.perform(get("/actuator").header(HttpHeaders.AUTHORIZATION, "Basic eDp5"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, "Basic realm=\"Realm\""));
    }

    @Test
    void redirectToTheLoginPage_namesTheFullUrl() throws Exception {
        mockMvc.perform(get("/").accept(MediaType.TEXT_HTML))
                .andExpect(redirectedUrl("http://localhost/login"));
        mockMvc.perform(get("/oauth2/device_verification").accept(MediaType.TEXT_HTML))
                .andExpect(redirectedUrl("http://localhost/login"));
    }

    @Test
    void deviceAuthorizationEndpoint_isServed() throws Exception {
        mockMvc.perform(get("/.well-known/openid-configuration"))
                .andExpect(
                        jsonPath("$.device_authorization_endpoint")
                                .value(Matchers.endsWith("/oauth2/device_authorization")));
        mockMvc.perform(post("/oauth2/device_authorization").accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isUnauthorized());
    }
}

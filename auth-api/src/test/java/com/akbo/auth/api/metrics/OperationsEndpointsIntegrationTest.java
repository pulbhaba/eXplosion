package com.akbo.auth.api.metrics;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.actuate.observability.AutoConfigureObservability;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/**
 * The actuator endpoints as the application exposes them: probes for anyone, without details, and
 * everything else for ADMIN accounts only.
 */
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.MOCK,
        classes = com.akbo.auth.api.AuthApplication.class)
@AutoConfigureMockMvc
@AutoConfigureObservability(tracing = false)
@TestPropertySource(locations = "classpath:application-test.properties")
@DirtiesContext
class OperationsEndpointsIntegrationTest {

    @Autowired MockMvc mockMvc;

    @Test
    void probes_answerAnonymousCallersWithTheStatusOnly() throws Exception {
        for (String path :
                new String[] {
                    "/actuator/health", "/actuator/health/liveness", "/actuator/health/readiness"
                }) {
            mockMvc.perform(get(path))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.status", equalTo("UP")))
                    .andExpect(jsonPath("$.components").doesNotExist())
                    .andExpect(jsonPath("$.details").doesNotExist());
        }
    }

    @Test
    void readiness_includesTheDatabase_andLivenessDoesNot() throws Exception {
        mockMvc.perform(get("/actuator/health/readiness").with(user("ops").roles("ADMIN")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.components.db.status", equalTo("UP")))
                .andExpect(jsonPath("$.components.readinessState.status", equalTo("UP")));
        mockMvc.perform(get("/actuator/health/liveness").with(user("ops").roles("ADMIN")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.components.livenessState.status", equalTo("UP")))
                .andExpect(jsonPath("$.components.db").doesNotExist());
    }

    @Test
    void healthDetails_areHiddenFromNonAdminAccounts() throws Exception {
        mockMvc.perform(get("/actuator/health/readiness").with(user("someone").roles("USER")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status", equalTo("UP")))
                .andExpect(jsonPath("$.components").doesNotExist());
    }

    @Test
    void metricsEndpoints_requireAnAdminAccount() throws Exception {
        for (String path : new String[] {"/actuator/metrics", "/actuator/prometheus"}) {
            mockMvc.perform(get(path)).andExpect(status().isUnauthorized());
            mockMvc.perform(get(path).with(user("someone").roles("USER")))
                    .andExpect(status().isForbidden());
            mockMvc.perform(get(path).with(user("ops").roles("ADMIN"))).andExpect(status().isOk());
        }
    }

    @Test
    void prometheus_publishesTheAuthenticationCounters() throws Exception {
        mockMvc.perform(get("/actuator/prometheus").with(user("ops").roles("ADMIN")))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("# TYPE auth_logins_total counter")))
                .andExpect(content().string(not(containsString("username"))));
    }

    @Test
    void mappings_isNotExposed() throws Exception {
        mockMvc.perform(get("/actuator/mappings")).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/actuator/mappings").with(user("ops").roles("ADMIN")))
                .andExpect(status().isNotFound());
    }
}

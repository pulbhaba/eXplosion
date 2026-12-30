package com.akbo.auth.api.controller;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.after;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.verify;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import com.akbo.auth.api.service.UserService;
import com.akbo.auth.api.service.notification.PasswordResetNotificationService;
import com.akbo.auth.dao.repository.UserRepository;
import com.akbo.auth.dto.Role;
import com.akbo.auth.dto.UserDto;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

/** A whole reset through the hosted pages, from the link on the sign-in page. */
@SpringBootTest(classes = com.akbo.auth.api.AuthApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(
        locations = "classpath:application-test.properties",
        properties = "app.auth.password-reset.sign-in-link=true")
@DirtiesContext
class PasswordResetPageIntegrationTest {

    private static final String PASSWORD = "First-Password1";
    private static final String NEW_PASSWORD = "Second-Password2";
    private static final AtomicInteger ADDRESS = new AtomicInteger();

    @Autowired MockMvc mockMvc;
    @Autowired UserService userService;
    @Autowired UserRepository userRepository;
    @Autowired PasswordEncoder passwordEncoder;
    @MockitoBean PasswordResetNotificationService notifications;

    @Test
    void signInPage_offersTheReset() throws Exception {
        String page =
                mockMvc.perform(get("/login").accept(MediaType.TEXT_HTML))
                        .andExpect(status().isOk())
                        .andExpect(content().string(containsString("name=\"_csrf\"")))
                        .andReturn()
                        .getResponse()
                        .getContentAsString();
        assertThat(page).containsOnlyOnce("href=\"/password-reset\"").contains("</html>");
        mockMvc.perform(get("/password-reset"))
                .andExpect(status().isOk())
                .andExpect(content().contentTypeCompatibleWith(MediaType.TEXT_HTML))
                .andExpect(content().string(containsString("name=\"_csrf\"")));
    }

    @Test
    void reset_setsThePasswordOnce() throws Exception {
        createAccount("page-reset");
        ask("page-reset").andExpect(status().isOk());
        ArgumentCaptor<String> key = ArgumentCaptor.forClass(String.class);
        verify(notifications, timeout(10_000))
                .notify(
                        argThat(user -> user != null && "page-reset".equals(user.getUsername())),
                        key.capture());
        String address = "/password-reset/" + key.getValue();

        mockMvc.perform(get(address))
                .andExpect(status().isOk())
                .andExpect(header().string("Referrer-Policy", "same-origin"))
                .andExpect(content().string(containsString("name=\"_csrf\"")));
        mockMvc.perform(change(address, NEW_PASSWORD, "Other-Password3").with(csrf()))
                .andExpect(status().isBadRequest())
                .andExpect(content().string(containsString("do not match")));
        mockMvc.perform(change(address, "weak", "weak").with(csrf()))
                .andExpect(status().isBadRequest())
                .andExpect(content().string(containsString("does not meet the rules")));
        mockMvc.perform(change(address, NEW_PASSWORD, NEW_PASSWORD))
                .andExpect(status().isForbidden());
        assertThat(matches("page-reset", PASSWORD)).isTrue();

        mockMvc.perform(change(address, NEW_PASSWORD, NEW_PASSWORD).with(csrf()))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("href=\"/login\"")));
        assertThat(matches("page-reset", NEW_PASSWORD)).isTrue();

        mockMvc.perform(change(address, PASSWORD, PASSWORD).with(csrf()))
                .andExpect(status().isGone());
        assertThat(matches("page-reset", NEW_PASSWORD)).isTrue();
    }

    @Test
    void request_answersTheSameForAnUnknownAccount() throws Exception {
        createAccount("page-known");
        String known = ask("page-known").andReturn().getResponse().getContentAsString();
        String unknown = ask("page-nobody").andReturn().getResponse().getContentAsString();
        assertThat(unknown.replace("page-nobody", "page-known")).isEqualTo(known);
    }

    @Test
    void request_escapesTheNameAndNeedsOne() throws Exception {
        createAccount("page-forged");
        ask("<script>x</script>")
                .andExpect(status().isOk())
                .andExpect(content().string(not(containsString("<script>"))));
        ask(" ").andExpect(status().isBadRequest());
        mockMvc.perform(post("/password-reset").param("username", "page-forged"))
                .andExpect(status().isForbidden());
        // Only this account: requests of the other tests may still be running in the background
        verify(notifications, after(300).never())
                .notify(
                        argThat(user -> user != null && "page-forged".equals(user.getUsername())),
                        anyString());
    }

    private org.springframework.test.web.servlet.ResultActions ask(final String username)
            throws Exception {
        // Its own address, so the rate limit does not join the tests together
        String address = "10.9.0." + ADDRESS.incrementAndGet();
        return mockMvc.perform(
                post("/password-reset")
                        .with(
                                request -> {
                                    request.setRemoteAddr(address);
                                    return request;
                                })
                        .with(csrf())
                        .param("username", username));
    }

    private static MockHttpServletRequestBuilder change(
            final String address, final String password, final String confirm) {
        return post(address).param("password", password).param("confirm", confirm);
    }

    private boolean matches(final String username, final String password) {
        return passwordEncoder.matches(
                password, userRepository.findByUsername(username).orElseThrow().getPassword());
    }

    private void createAccount(final String username) {
        UserDto user = new UserDto();
        user.setUsername(username);
        user.setPassword(PASSWORD);
        user.setFirstName("Page");
        user.setLastName("Reset");
        user.setEmailAddress(username + "@example.com");
        user.setEnabled(true);
        user.setRoles(Set.of(Role.ROLE_USER));
        userService.registerUser(user);
    }
}

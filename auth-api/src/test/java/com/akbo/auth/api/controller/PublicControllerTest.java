package com.akbo.auth.api.controller;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;
import com.akbo.auth.api.service.PasswordService;
import com.akbo.auth.api.service.UserService;
import com.akbo.auth.aspect.GlobalExceptionHandler;
import com.akbo.auth.dto.PasswordChangeDto;
import com.akbo.auth.dto.Role;
import com.akbo.auth.dto.UserDto;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

@ExtendWith(MockitoExtension.class)
class PublicControllerTest {

    MockMvc mockMvc;

    ObjectMapper objectMapper = new ObjectMapper();

    @Mock PasswordService passwordService;

    @Mock UserService userService;

    @Mock RegisteredClientRepository registeredClientRepository;

    @InjectMocks PublicController controller;

    @BeforeEach
    void setUp() {
        mockMvc =
                MockMvcBuilders.standaloneSetup(controller)
                        .setControllerAdvice(new GlobalExceptionHandler())
                        .build();
    }

    @Test
    void changePassword_returnsSuccessMessage() throws Exception {
        PasswordChangeDto dto = new PasswordChangeDto();
        dto.setRequestKey("req-123");
        dto.setNewPassword("new");

        when(passwordService.changePassword(any(PasswordChangeDto.class)))
                .thenReturn(java.util.Map.of("message", "Password successfully changed."));

        mockMvc.perform(
                        post("/public/change-password/")
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(objectMapper.writeValueAsString(dto)))
                .andExpect(status().isOk())
                .andExpect(content().contentType(MediaType.APPLICATION_JSON))
                .andExpect(jsonPath("$.message").value("Password successfully changed."));

        ArgumentCaptor<PasswordChangeDto> captor = ArgumentCaptor.forClass(PasswordChangeDto.class);
        verify(passwordService).changePassword(captor.capture());
        assertThat(captor.getValue().getRequestKey()).isEqualTo("req-123");
    }

    @Test
    void requestPasswordReset_invokesService_andReturnsOk() throws Exception {
        mockMvc.perform(get("/public/user/{username}/reset-password", "bob"))
                .andExpect(status().isOk());
        verify(passwordService, times(1)).RequestPasswordChange(eq("bob"));
    }

    @Test
    void registerUser_returnsCreatedUser() throws Exception {
        UserDto saved = new UserDto();
        saved.setId(42L);
        saved.setUsername("charlie");
        saved.setEnabled(true);

        when(userService.registerUser(any(UserDto.class))).thenReturn(saved);

        mockMvc.perform(
                        post("/public/user/register")
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(
                                        """
                                        {"username": "charlie", "password": "secret"}
                                        """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(42))
                .andExpect(jsonPath("$.username").value("charlie"))
                .andExpect(jsonPath("$.password").doesNotExist());

        ArgumentCaptor<UserDto> captor = ArgumentCaptor.forClass(UserDto.class);
        verify(userService).registerUser(captor.capture());
        assertThat(captor.getValue().getUsername()).isEqualTo("charlie");
        assertThat(captor.getValue().getPassword()).isEqualTo("secret");
    }

    @Test
    void registerUser_rejectsUsernameOfRegisteredClient() throws Exception {
        when(registeredClientRepository.findByClientId("albedo-client"))
                .thenReturn(mock(RegisteredClient.class));

        mockMvc.perform(
                        post("/public/user/register")
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(
                                        """
                                        {"username": "albedo-client", "password": "ValidPassword1!"}
                                        """))
                .andExpect(status().isBadRequest());

        verifyNoInteractions(userService);
    }

    @Test
    void registerUser_ignoresCallerSuppliedIdRolesAndEnabledState() throws Exception {
        when(userService.registerUser(any(UserDto.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));

        mockMvc.perform(
                        post("/public/user/register")
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(
                                        """
                                        {
                                          "id": 7,
                                          "username": "privileged-caller",
                                          "password": "ValidPassword1!",
                                          "emailAddress": "caller@example.com",
                                          "enabled": false,
                                          "roles": ["ROLE_ADMIN", "ROLE_EDITOR"]
                                        }
                                        """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enabled").value(true))
                .andExpect(jsonPath("$.roles[0]").value("ROLE_USER"));

        ArgumentCaptor<UserDto> captor = ArgumentCaptor.forClass(UserDto.class);
        verify(userService).registerUser(captor.capture());
        UserDto registration = captor.getValue();
        assertThat(registration.getId()).isNull();
        assertThat(registration.getPassword()).isEqualTo("ValidPassword1!");
        assertThat(registration.getEnabled()).isTrue();
        assertThat(registration.getRoles()).containsExactly(Role.ROLE_USER);
    }
}

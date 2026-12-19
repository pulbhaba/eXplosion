package com.akbo.auth.api.controller;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;
import com.akbo.auth.api.service.RoleUpdateRequestService;
import com.akbo.auth.api.service.TokenLogoutService;
import com.akbo.auth.api.service.UserService;
import com.akbo.auth.aspect.GlobalExceptionHandler;
import com.akbo.auth.dto.Role;
import com.akbo.auth.dto.RoleUpdateRequestCreateDto;
import com.akbo.auth.dto.RoleUpdateRequestDto;
import com.akbo.auth.dto.UserDto;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.List;

@ExtendWith(MockitoExtension.class)
class UserControllerTest {

    MockMvc mockMvc;

    @Mock UserService userService;
    @Mock TokenLogoutService tokenLogoutService;
    @Mock RoleUpdateRequestService roleUpdateRequestService;

    @InjectMocks UserController controller;

    @BeforeEach
    void setUp() {
        mockMvc =
                MockMvcBuilders.standaloneSetup(controller)
                        .setControllerAdvice(new GlobalExceptionHandler())
                        .build();
    }

    @Test
    void getUser_returnsOwnRecord() throws Exception {
        UserDto dto = new UserDto();
        dto.setId(7L);
        dto.setUsername("dora");
        dto.setPassword("{bcrypt}hash");
        when(userService.getUser(eq("dora"))).thenReturn(dto);

        mockMvc.perform(
                        get("/user/{username}", "dora")
                                .principal(account("dora", "ROLE_USER"))
                                .accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(content().contentType(MediaType.APPLICATION_JSON))
                .andExpect(jsonPath("$.id").value(7))
                .andExpect(jsonPath("$.username").value("dora"))
                .andExpect(jsonPath("$.password").doesNotExist());
    }

    @Test
    void getUser_returnsAnyRecordToAdmin() throws Exception {
        UserDto dto = new UserDto();
        dto.setUsername("dora");
        when(userService.getUser(eq("dora"))).thenReturn(dto);

        mockMvc.perform(
                        get("/user/{username}", "dora")
                                .principal(account("root", "ROLE_ADMIN"))
                                .accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("dora"));
    }

    @Test
    void getUser_returnsNotFoundToAdminForUnknownAccount() throws Exception {
        when(userService.getUser(eq("nobody"))).thenThrow(new UsernameNotFoundException("missing"));

        mockMvc.perform(
                        get("/user/{username}", "nobody")
                                .principal(account("root", "ROLE_ADMIN"))
                                .accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.statusCode").value(404));
    }

    @Test
    void getUser_forbidsAnotherAccountsRecordWithoutAdminRole() throws Exception {
        mockMvc.perform(
                        get("/user/{username}", "admin")
                                .principal(account("dora", "ROLE_USER", "ROLE_EDITOR"))
                                .accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.data.stackTrace").doesNotExist());

        verifyNoInteractions(userService);
    }

    @Test
    void requestRoleUpdate_usesAuthenticatedSubject() {
        Authentication dora = account("dora", "ROLE_USER");
        RoleUpdateRequestCreateDto createDto = new RoleUpdateRequestCreateDto();
        createDto.setRequestedRole(Role.ROLE_EDITOR);
        RoleUpdateRequestDto responseDto = new RoleUpdateRequestDto();
        responseDto.setUsername("dora");
        responseDto.setRequestedRole(Role.ROLE_EDITOR);
        when(roleUpdateRequestService.createRequest("dora", createDto)).thenReturn(responseDto);

        ResponseEntity<RoleUpdateRequestDto> response =
                controller.requestRoleUpdate(dora, createDto);

        assertNotNull(response.getBody());
        assertEquals("dora", response.getBody().getUsername());
        verify(roleUpdateRequestService).createRequest("dora", createDto);
    }

    @Test
    void listMyRoleUpdateRequests_usesAuthenticatedSubject() {
        Authentication dora = account("dora", "ROLE_USER");
        RoleUpdateRequestDto responseDto = new RoleUpdateRequestDto();
        when(roleUpdateRequestService.listRequestsForUser("dora")).thenReturn(List.of(responseDto));

        ResponseEntity<List<RoleUpdateRequestDto>> response =
                controller.listMyRoleUpdateRequests(dora);

        assertEquals(List.of(responseDto), response.getBody());
    }

    private Authentication account(final String username, final String... roles) {
        return new TestingAuthenticationToken(username, "n/a", roles);
    }
}

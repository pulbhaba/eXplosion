package com.akbo.auth.api.service.impl;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;
import com.akbo.auth.api.config.AuthRolesProperties;
import com.akbo.auth.api.config.RoleCatalog;
import com.akbo.auth.dao.entity.User;
import com.akbo.auth.dao.repository.UserRepository;
import com.akbo.auth.dto.Role;
import com.akbo.auth.dto.UserDto;
import com.akbo.auth.exception.BadRequestException;
import com.akbo.auth.exception.ConflictException;
import com.akbo.auth.util.UsernamePolicy;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.Spy;
import org.mockito.junit.jupiter.MockitoExtension;
import org.modelmapper.ModelMapper;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.Optional;
import java.util.Set;

@ExtendWith(MockitoExtension.class)
class UserServiceImplTest {

    @Mock private UserRepository userRepository;

    @Mock private PasswordEncoder passwordEncoder;

    @Mock private ModelMapper modelMapper;

    @Spy private RoleCatalog roleCatalog = new RoleCatalog(new AuthRolesProperties());

    @InjectMocks private UserServiceImpl userService;

    private User user;
    private UserDto userDto;

    @BeforeEach
    void setUp() {
        user = new User();
        user.setId(1L);
        user.setUsername("testuser");
        user.setPassword("encodedPassword");

        userDto = new UserDto();
        userDto.setUsername("testuser");
        userDto.setPassword("ValidPassword1!");
        userDto.setRoles(Set.of(Role.ROLE_USER));
    }

    @Test
    void createUser_newUserInfo() {
        when(userRepository.findByUsername(userDto.getUsername())).thenReturn(Optional.empty());
        when(passwordEncoder.encode(anyString())).thenReturn("encodedPassword");
        when(userRepository.save(any(User.class))).thenReturn(user);

        UserDto created = userService.createUser(userDto);

        assertNotNull(created);
        assertEquals(userDto.getUsername(), created.getUsername());
        verify(userRepository).save(any(User.class));
    }

    @Test
    void createUser_weakPassword_isRejected() {
        userDto.setPassword("weak");

        assertThrows(BadRequestException.class, () -> userService.createUser(userDto));
        verifyNoInteractions(userRepository, passwordEncoder);
    }

    @Test
    void createUser_existingUser_byId() {
        userDto.setId(1L);
        when(userRepository.findById(1L)).thenReturn(Optional.of(user));

        UserDto result = userService.createUser(userDto);

        assertNotNull(result);
        assertEquals(user.getUsername(), result.getUsername());
        verify(userRepository, never()).save(any());
    }

    @Test
    void createUser_existingUser_byExactUsername_isReturned() {
        when(userRepository.findByUsername("testuser")).thenReturn(Optional.of(user));

        UserDto result = userService.createUser(userDto);

        assertEquals(1L, result.getId());
        assertEquals("testuser", result.getUsername());
        verify(userRepository, never()).existsByUsernameIgnoreCase(any());
        verify(userRepository, never()).save(any());
    }

    @Test
    void createUser_existingUser_withStoredLegacyDisplayName_isReturned() {
        // A joiner next to a space was accepted before the joiner rule was tightened
        user.setDisplayName("Ink \u200D Pen");
        userDto.setDisplayName("Ink \u200D Pen");
        when(userRepository.findByUsername("testuser")).thenReturn(Optional.of(user));

        UserDto result = userService.createUser(userDto);

        assertEquals(1L, result.getId());
        verify(userRepository, never()).save(any());
    }

    @Test
    void createUser_newUser_invalidDisplayName_isRejected() {
        userDto.setDisplayName("Ink \u200D Pen");
        when(userRepository.findByUsername("testuser")).thenReturn(Optional.empty());

        assertThrows(BadRequestException.class, () -> userService.createUser(userDto));
        verify(userRepository, never()).save(any());
    }

    @Test
    void createUser_invalidUsername_isRejected() {
        userDto.setUsername("bad/name");
        when(userRepository.findByUsername("bad/name")).thenReturn(Optional.empty());

        BadRequestException error =
                assertThrows(BadRequestException.class, () -> userService.createUser(userDto));

        assertEquals(UsernamePolicy.INVALID_MESSAGE, error.getStatusText());
        verify(userRepository, never()).save(any());
    }

    @Test
    void createUser_reservedUsername_isRejected() {
        userDto.setUsername("Users");
        when(userRepository.findByUsername("Users")).thenReturn(Optional.empty());

        BadRequestException error =
                assertThrows(BadRequestException.class, () -> userService.createUser(userDto));

        assertEquals(UsernamePolicy.NOT_AVAILABLE_MESSAGE, error.getStatusText());
        verify(userRepository, never()).save(any());
    }

    @Test
    void createUser_caseVariantOfExistingUsername_isConflict() {
        // MySQL's case-insensitive collation returns the stored "testuser" for "TestUser"
        userDto.setUsername("TestUser");
        when(userRepository.findByUsername("TestUser")).thenReturn(Optional.of(user));
        when(userRepository.existsByUsernameIgnoreCase("TestUser")).thenReturn(true);

        ConflictException error =
                assertThrows(ConflictException.class, () -> userService.createUser(userDto));

        assertEquals(UsernamePolicy.NOT_AVAILABLE_MESSAGE, error.getStatusText());
        verify(userRepository, never()).save(any());
    }

    @Test
    void createUser_caseVariant_isConflictWhenLookupIsCaseSensitive() {
        // H2 compares exactly, so the lookup finds nothing and the case-insensitive check decides
        userDto.setUsername("TestUser");
        when(userRepository.findByUsername("TestUser")).thenReturn(Optional.empty());
        when(userRepository.existsByUsernameIgnoreCase("TestUser")).thenReturn(true);

        assertThrows(ConflictException.class, () -> userService.createUser(userDto));
        verify(userRepository, never()).save(any());
    }

    @Test
    void createUser_userDetails() {
        UserDetails userDetails = mock(UserDetails.class);
        when(modelMapper.map(userDetails, UserDto.class)).thenReturn(userDto);
        when(userRepository.findByUsername(userDto.getUsername())).thenReturn(Optional.empty());
        when(userRepository.save(any(User.class))).thenReturn(user);

        userService.createUser(userDetails);

        verify(userRepository).save(any());
    }

    @Test
    void updateUser() {
        UserDetails userDetails = user;
        userService.updateUser(userDetails);
        verify(userRepository).save(user);
    }

    @Test
    void deleteUser_exists() {
        when(userRepository.findByUsername("testuser")).thenReturn(Optional.of(user));
        userService.deleteUser("testuser");
        verify(userRepository).deleteById(1L);
    }

    @Test
    void deleteUser_notExists() {
        when(userRepository.findByUsername("unknown")).thenReturn(Optional.empty());
        assertThrows(UsernameNotFoundException.class, () -> userService.deleteUser("unknown"));
        verify(userRepository, never()).deleteById(any());
    }

    @Test
    void userExists() {
        when(userRepository.findByUsername("testuser")).thenReturn(Optional.of(user));
        assertTrue(userService.userExists("testuser"));
    }

    @Test
    void loadUserByUsername_success() {
        when(userRepository.findByUsername("testuser")).thenReturn(Optional.of(user));
        assertEquals(user, userService.loadUserByUsername("testuser"));
    }

    @Test
    void loadUserByUsername_notFound() {
        when(userRepository.findByUsername("unknown")).thenReturn(Optional.empty());
        assertThrows(
                UsernameNotFoundException.class, () -> userService.loadUserByUsername("unknown"));
    }

    @Test
    void getUser() {
        when(userRepository.findByUsername("testuser")).thenReturn(Optional.of(user));
        UserDto result = userService.getUser("testuser");
        assertNotNull(result);
        assertEquals(userDto.getUsername(), result.getUsername());
    }
}

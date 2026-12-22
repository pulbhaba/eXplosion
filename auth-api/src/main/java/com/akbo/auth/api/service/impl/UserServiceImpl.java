package com.akbo.auth.api.service.impl;

import com.akbo.auth.api.config.RoleCatalog;
import com.akbo.auth.api.service.UserService;
import com.akbo.auth.dao.entity.User;
import com.akbo.auth.dao.entity.UserRole;
import com.akbo.auth.dao.repository.UserRepository;
import com.akbo.auth.dto.UserDto;
import com.akbo.auth.exception.ConflictException;
import com.akbo.auth.util.AccountFieldPolicy;
import com.akbo.auth.util.PasswordPolicy;
import com.akbo.auth.util.UsernamePolicy;
import lombok.RequiredArgsConstructor;
import org.modelmapper.ModelMapper;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.util.HashSet;
import java.util.Objects;

@Service
@RequiredArgsConstructor
public class UserServiceImpl implements UserService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final ModelMapper modelMapper;

    /** Application clock; the account lock check reads it (see {@link User#isLockedAt}). */
    private final RoleCatalog roleCatalog;

    private final Clock clock;

    static final String USERNAME_NOT_AVAILABLE = UsernamePolicy.NOT_AVAILABLE_MESSAGE;
    static final String EMAIL_IN_USE = "This email address is already used by another account.";

    /**
     * Public self-registration. Applies the {@link UsernamePolicy} and the same profile rules as
     * {@code PATCH /user/me}, and never reveals an existing account: a taken username (ignoring
     * case) or email address is a {@code 409} with a generic message.
     */
    @Override
    @Transactional
    public UserDto registerUser(final UserDto registration) {
        final String username = UsernamePolicy.validate(registration.getUsername());
        PasswordPolicy.validate(registration.getPassword());
        final User newUser = new User();
        newUser.setUsername(username);
        newUser.setDisplayName(AccountFieldPolicy.displayName(registration.getDisplayName()));
        newUser.setFirstName(
                AccountFieldPolicy.personName("firstName", registration.getFirstName()));
        newUser.setLastName(AccountFieldPolicy.personName("lastName", registration.getLastName()));
        newUser.setEmailAddress(AccountFieldPolicy.emailAddress(registration.getEmailAddress()));

        if (userRepository.existsByUsernameIgnoreCase(username)) {
            throw new ConflictException(USERNAME_NOT_AVAILABLE);
        }
        if (userRepository.existsByEmailAddressIgnoreCase(newUser.getEmailAddress())) {
            throw new ConflictException(EMAIL_IN_USE);
        }
        newUser.setEnabled(true);
        newUser.setAuthorities(new HashSet<>());
        if (registration.getRoles() != null) {
            registration
                    .getRoles()
                    .forEach(
                            role -> {
                                roleCatalog.require(role);
                                newUser.getAuthorities().add(new UserRole(role));
                            });
        }
        newUser.setPassword(passwordEncoder.encode(registration.getPassword()));
        try {
            return mapToDto(userRepository.saveAndFlush(newUser));
        } catch (DataIntegrityViolationException ex) {
            // A concurrent registration took the username (unique, case-insensitive on MySQL)
            throw new ConflictException(USERNAME_NOT_AVAILABLE);
        }
    }

    @Override
    public UserDto createUser(final UserDto user) {
        PasswordPolicy.validate(user.getPassword());
        final User existingUser;
        // early exit: an existing account is returned only for its id or its exact username.
        // findByUsername ignores case on MySQL, so the stored name is compared again here and a
        // case variant falls through to the 409 below on every database.
        if (Objects.nonNull(user.getId()))
            existingUser = userRepository.findById(user.getId()).orElse(null);
        else
            existingUser =
                    userRepository
                            .findByUsername(user.getUsername())
                            .filter(found -> found.getUsername().equals(user.getUsername()))
                            .orElse(null);

        if (Objects.nonNull(existingUser)) return mapToDto(existingUser);

        UsernamePolicy.validate(user.getUsername());
        // Validated only when a new account is created, so a repeat call that matches an existing
        // account with a stored legacy name is never refused.
        final String displayName = AccountFieldPolicy.displayName(user.getDisplayName());
        if (userRepository.existsByUsernameIgnoreCase(user.getUsername())) {
            throw new ConflictException(USERNAME_NOT_AVAILABLE);
        }
        final User newUser = new User();
        newUser.setUsername(user.getUsername());
        newUser.setFirstName(user.getFirstName());
        newUser.setLastName(user.getLastName());
        newUser.setEmailAddress(user.getEmailAddress());
        newUser.setDisplayName(displayName);
        newUser.setEnabled(true);
        newUser.setAuthorities(new HashSet<>());
        if (user.getRoles() != null) {
            user.getRoles()
                    .forEach(
                            role -> {
                                roleCatalog.require(role);
                                newUser.getAuthorities().add(new UserRole(role));
                            });
        }
        newUser.setPassword(passwordEncoder.encode(user.getPassword()));
        final User savedUser = userRepository.save(newUser);
        return mapToDto(savedUser);
    }

    @Override
    public void createUser(final UserDetails user) {
        createUser(modelMapper.map(user, UserDto.class));
    }

    @Override
    public void updateUser(final UserDetails user) {
        userRepository.save((User) user);
    }

    @Override
    public void deleteUser(final String username) {
        userRepository
                .findByUsername(username)
                .ifPresentOrElse(
                        user -> userRepository.deleteById(user.getId()),
                        () -> {
                            throw new UsernameNotFoundException(
                                    "The user does not exist in the system");
                        });
    }

    @Override
    public void changePassword(final String oldPassword, final String newPassword) {}

    @Override
    public boolean userExists(final String username) {
        return userRepository.findByUsername(username).isPresent();
    }

    @Override
    public UserDetails loadUserByUsername(final String username) throws UsernameNotFoundException {
        final User user =
                userRepository
                        .findByUsername(username)
                        .orElseThrow(
                                () ->
                                        new UsernameNotFoundException(
                                                "The username was not found in the system"));
        // Evaluate the failed-login lock with the clock that recorded it
        user.setLockClock(clock);
        return user;
    }

    @Override
    public UserDto getUser(final String username) {
        final User user = (User) loadUserByUsername(username);
        return mapToDto(user);
    }

    private UserDto mapToDto(User user) {
        final UserDto userDto = new UserDto();
        userDto.setId(user.getId());
        userDto.setUsername(user.getUsername());
        userDto.setSubject(user.getSubject());
        userDto.setFirstName(user.getFirstName());
        userDto.setLastName(user.getLastName());
        userDto.setEmailAddress(user.getEmailAddress());
        userDto.setEmailVerified(user.isEmailVerified());
        userDto.setDisplayName(user.getDisplayName());
        userDto.setEnabled(user.isEnabled());
        userDto.setRoles(new HashSet<>());
        if (user.getAuthorities() != null) {
            user.getAuthorities().forEach(authority -> userDto.getRoles().add(authority.getRole()));
        }
        return userDto;
    }
}

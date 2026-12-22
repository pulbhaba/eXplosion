package com.akbo.auth.dto;

import com.fasterxml.jackson.annotation.JsonProperty;
import lombok.Data;
import lombok.EqualsAndHashCode;

import java.util.Set;

@Data
@EqualsAndHashCode(callSuper = true)
public class UserDto extends AbstractDto {
    private String username;

    /** Accepted on input only; never written to a response. */
    @JsonProperty(access = JsonProperty.Access.WRITE_ONLY)
    private String password;

    private String firstName;
    private String lastName;
    private String emailAddress;

    /** Optional pen name shown to other users; see {@code AccountFieldPolicy#displayName}. */
    private String displayName;

    private Boolean enabled;
    private Set<String> roles;
}

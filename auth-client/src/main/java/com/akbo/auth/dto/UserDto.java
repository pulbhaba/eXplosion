package com.akbo.auth.dto;

import com.fasterxml.jackson.annotation.JsonProperty;
import lombok.Data;
import lombok.EqualsAndHashCode;

import java.util.Set;

@Data
@EqualsAndHashCode(callSuper = true)
public class UserDto extends AbstractDto {
    private String username;

    /**
     * The account's immutable opaque subject, the {@code sub} of tokens for clients with the {@code
     * opaque} subject type. Assigned by the service when the account is created; a value sent with
     * a registration is ignored.
     */
    private String subject;

    /** Accepted on input only; never written to a response. */
    @JsonProperty(access = JsonProperty.Access.WRITE_ONLY)
    private String password;

    private String firstName;
    private String lastName;
    private String emailAddress;

    /**
     * Whether the owner proved control of {@link #emailAddress}. Set by the service only; a value
     * sent with a registration is ignored.
     */
    @JsonProperty(access = JsonProperty.Access.READ_ONLY)
    private Boolean emailVerified;

    /** Optional pen name shown to other users; see {@code AccountFieldPolicy#displayName}. */
    private String displayName;

    private Boolean enabled;
    private Set<String> roles;
}

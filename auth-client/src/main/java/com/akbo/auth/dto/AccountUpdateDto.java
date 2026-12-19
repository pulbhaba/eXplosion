package com.akbo.auth.dto;

import com.fasterxml.jackson.annotation.JsonAnySetter;
import com.fasterxml.jackson.annotation.JsonIgnore;
import lombok.Getter;

import java.util.Set;
import java.util.TreeSet;

/**
 * A partial update of the signed-in account. A field left out of the request is unchanged; a field
 * sent as {@code null} or blank clears it, except {@code emailAddress}, which cannot be cleared.
 * Any other field (for example {@code username} or {@code roles}) is recorded as not editable.
 */
@Getter
public class AccountUpdateDto {
    private String displayName;
    private String firstName;
    private String lastName;
    private String emailAddress;

    @JsonIgnore private boolean displayNameSet;
    @JsonIgnore private boolean firstNameSet;
    @JsonIgnore private boolean lastNameSet;
    @JsonIgnore private boolean emailAddressSet;

    @JsonIgnore private final Set<String> unsupportedFields = new TreeSet<>();

    public void setDisplayName(final String displayName) {
        this.displayName = displayName;
        this.displayNameSet = true;
    }

    public void setFirstName(final String firstName) {
        this.firstName = firstName;
        this.firstNameSet = true;
    }

    public void setLastName(final String lastName) {
        this.lastName = lastName;
        this.lastNameSet = true;
    }

    public void setEmailAddress(final String emailAddress) {
        this.emailAddress = emailAddress;
        this.emailAddressSet = true;
    }

    @JsonAnySetter
    public void setUnsupportedField(final String name, final Object value) {
        unsupportedFields.add(name);
    }
}

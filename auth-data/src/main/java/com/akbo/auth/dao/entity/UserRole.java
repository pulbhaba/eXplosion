package com.akbo.auth.dao.entity;

import jakarta.persistence.*;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.hibernate.envers.Audited;
import org.springframework.security.core.GrantedAuthority;

/** */
@Data
@Table(name = "roles")
@Entity
@Audited(withModifiedFlag = true)
@AllArgsConstructor
@NoArgsConstructor
public class UserRole implements GrantedAuthority {

    @Id
    @Column(name = "role", length = 64, nullable = false)
    private String role;

    @Override
    public String getAuthority() {
        return role;
    }
}

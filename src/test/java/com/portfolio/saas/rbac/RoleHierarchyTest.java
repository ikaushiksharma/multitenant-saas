package com.portfolio.saas.rbac;

import static org.assertj.core.api.Assertions.assertThat;

import com.portfolio.saas.domain.Role;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/** Pure unit tests of the role hierarchy — no Spring, no database. */
class RoleHierarchyTest {

    @ParameterizedTest
    @CsvSource({
            "OWNER,  OWNER,  true",
            "OWNER,  ADMIN,  true",
            "OWNER,  MEMBER, true",
            "OWNER,  VIEWER, true",
            "ADMIN,  OWNER,  false",
            "ADMIN,  ADMIN,  true",
            "ADMIN,  MEMBER, true",
            "MEMBER, ADMIN,  false",
            "MEMBER, VIEWER, true",
            "VIEWER, MEMBER, false",
            "VIEWER, VIEWER, true",
    })
    @DisplayName("privilege flows downward and never upward")
    void hierarchyIsTransitive(Role actual, Role required, boolean expected) {
        assertThat(actual.isAtLeast(required)).isEqualTo(expected);
    }

    @Test
    @DisplayName("an OWNER's token literally carries every lower role's authority")
    void authoritiesIncludeInheritedRoles() {
        // This is why @PreAuthorize can say hasRole('MEMBER') instead of enumerating
        // hasAnyRole('OWNER','ADMIN','MEMBER') — the version that silently breaks the moment a new
        // role is introduced.
        assertThat(Role.OWNER.authorities())
                .containsExactlyInAnyOrder("ROLE_OWNER", "ROLE_ADMIN", "ROLE_MEMBER", "ROLE_VIEWER");
    }

    @Test
    @DisplayName("a VIEWER carries only its own authority")
    void viewerHasNoInheritedPrivileges() {
        assertThat(Role.VIEWER.authorities()).containsExactly("ROLE_VIEWER");
    }

    @Test
    @DisplayName("expanding at issue time keeps request-path checks to string comparison")
    void authoritiesAreSelfContained() {
        // No runtime hierarchy lookup and no custom voter on the hot path: the token already says
        // everything Spring Security needs.
        assertThat(Role.ADMIN.authorities())
                .containsExactlyInAnyOrder("ROLE_ADMIN", "ROLE_MEMBER", "ROLE_VIEWER")
                .doesNotContain("ROLE_OWNER");
    }
}

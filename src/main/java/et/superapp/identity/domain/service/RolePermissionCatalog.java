package et.superapp.identity.domain.service;

import et.superapp.identity.domain.exception.ErrorCode;
import et.superapp.identity.domain.exception.IdentityException;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

public final class RolePermissionCatalog {
    public static final int STAFF_MIN_PASSWORD_LENGTH = 12;

    private static final Map<String, Set<String>> ROLE_PERMISSIONS = Map.of(
            "USER_ADMIN", Set.of("USER:CREATE", "USER:ASSIGN", "USER:VIEW"),
            "REVIEWER", Set.of("REVIEW:CLAIM", "REVIEW:DECIDE"),
            "SUPPORT", Set.of("USER:VIEW", "CASE:VIEW"),
            "FRAUD_ANALYST", Set.of("FRAUD:VIEW", "FRAUD:DECIDE"),
            "AUDITOR", Set.of("AUDIT:VIEW", "USER:VIEW"),
            "OPS_ADMIN", Set.of("USER:VIEW", "CONFIG:VIEW")
    );

    private RolePermissionCatalog() {}

    public static Set<String> permissionsForRoles(List<String> roles) {
        Set<String> permissions = new TreeSet<>();
        if (roles == null) {
            return permissions;
        }
        for (String role : roles) {
            Set<String> mapped = ROLE_PERMISSIONS.get(role);
            if (mapped != null) {
                permissions.addAll(mapped);
            }
        }
        return permissions;
    }

    public static void validateStaffRoles(List<String> roles) {
        if (roles == null || roles.isEmpty()) {
            throw new IdentityException(ErrorCode.VALIDATION_FAILED, "At least one role is required");
        }
        for (String role : roles) {
            if (role == null || role.isBlank() || role.length() > 64) {
                throw new IdentityException(ErrorCode.VALIDATION_FAILED, "Invalid role name");
            }
        }
    }

    public static void validateStaffPassword(String password) {
        if (password == null || password.length() < STAFF_MIN_PASSWORD_LENGTH) {
            throw new IdentityException(
                    ErrorCode.VALIDATION_FAILED,
                    "Staff password must be at least " + STAFF_MIN_PASSWORD_LENGTH + " characters");
        }
    }
}

package et.superapp.identity.adapter.in.web;

import java.util.List;
import java.util.UUID;

public record AuthenticatedPrincipal(
        UUID userId,
        UUID partyId,
        UUID sessionId,
        String kind,
        List<String> roles,
        List<String> permissions,
        boolean serviceCaller) {

    public boolean hasPermission(String permission) {
        return permissions != null && permissions.contains(permission);
    }

    public boolean isService() {
        return serviceCaller || "service".equals(kind) || (roles != null && roles.contains("service"));
    }
}

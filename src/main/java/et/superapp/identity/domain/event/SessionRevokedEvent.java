package et.superapp.identity.domain.event;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public record SessionRevokedEvent(UUID userId, List<UUID> sessionIds, Instant notBefore) implements DomainEvent {
    public SessionRevokedEvent {
        sessionIds = List.copyOf(sessionIds);
    }
    @Override
    public UUID aggregateId() { return userId; }
    @Override
    public String eventType() { return "session.revoked"; }
    @Override
    public int version() { return 1; }
}

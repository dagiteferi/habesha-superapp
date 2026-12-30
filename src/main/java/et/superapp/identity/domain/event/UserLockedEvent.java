package et.superapp.identity.domain.event;

import java.time.Instant;
import java.util.UUID;

public record UserLockedEvent(UUID userId, Instant until) implements DomainEvent {
    @Override
    public UUID aggregateId() { return userId; }
    @Override
    public String eventType() { return "user.locked"; }
    @Override
    public int version() { return 1; }
}

package et.superapp.identity.domain.event;

import java.util.UUID;

public record UserRegisteredEvent(UUID userId, String kind) implements DomainEvent {
    @Override
    public UUID aggregateId() { return userId; }
    @Override
    public String eventType() { return "user.registered"; }
    @Override
    public int version() { return 1; }
}

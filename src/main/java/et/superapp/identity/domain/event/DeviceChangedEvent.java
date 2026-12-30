package et.superapp.identity.domain.event;

import java.util.UUID;

public record DeviceChangedEvent(UUID userId, UUID partyId, UUID deviceId) implements DomainEvent {
    @Override
    public UUID aggregateId() { return userId; }
    @Override
    public String eventType() { return "device.changed"; }
    @Override
    public int version() { return 1; }
}

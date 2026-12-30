package et.superapp.identity.domain.event;

import java.util.UUID;

public sealed interface DomainEvent permits
        UserRegisteredEvent,
        UserLockedEvent,
        SessionRevokedEvent,
        DeviceChangedEvent {
    UUID aggregateId();
    String eventType();
    int version();
}

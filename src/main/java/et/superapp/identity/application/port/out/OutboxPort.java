package et.superapp.identity.application.port.out;

import et.superapp.identity.domain.event.DomainEvent;
import java.util.UUID;

public interface OutboxPort {
    void append(DomainEvent event, UUID tenantId, UUID correlationId, String requestId);
}

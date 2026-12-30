package et.superapp.identity.adapter.out.persistence;

import et.superapp.identity.application.port.out.OutboxPort;
import et.superapp.identity.domain.event.DeviceChangedEvent;
import et.superapp.identity.domain.event.DomainEvent;
import et.superapp.identity.domain.event.SessionRevokedEvent;
import et.superapp.identity.domain.event.UserLockedEvent;
import et.superapp.identity.domain.event.UserRegisteredEvent;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import tools.jackson.databind.json.JsonMapper;

@Component
public class OutboxAdapter implements OutboxPort {

    private final JdbcTemplate jdbc;
    private final JsonMapper mapper = JsonMapper.builder().build();

    public OutboxAdapter(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public void append(DomainEvent event, UUID tenantId, UUID correlationId, String requestId) {
        Map<String, Object> payload = toPayloadMap(event);
        String json = mapper.writeValueAsString(payload);
        UUID eventId = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO outbox_event
                  (id, aggregate_id, event_type, payload, created_at, tenant_id, version, correlation_id, request_id)
                VALUES (?, ?, ?, ?::jsonb, ?, ?, ?, ?, ?)
                """,
                eventId,
                event.aggregateId(),
                event.eventType(),
                json,
                Timestamp.from(Instant.now()),
                tenantId,
                event.version(),
                correlationId == null ? eventId : correlationId,
                requestId == null || requestId.isBlank() ? eventId.toString() : requestId);
    }

    private Map<String, Object> toPayloadMap(DomainEvent event) {
        Map<String, Object> map = new LinkedHashMap<>();
        switch (event) {
            case UserRegisteredEvent e -> {
                map.put("userId", e.userId().toString());
                map.put("kind", e.kind());
            }
            case UserLockedEvent e -> {
                map.put("userId", e.userId().toString());
                map.put("until", e.until().toString());
            }
            case SessionRevokedEvent e -> {
                map.put("userId", e.userId().toString());
                map.put("sessionIds", e.sessionIds().stream().map(UUID::toString).toList());
                map.put("notBefore", e.notBefore().toString());
            }
            case DeviceChangedEvent e -> {
                map.put("userId", e.userId().toString());
                map.put("partyId", e.partyId() == null ? null : e.partyId().toString());
                map.put("deviceId", e.deviceId().toString());
            }
        }
        return map;
    }
}

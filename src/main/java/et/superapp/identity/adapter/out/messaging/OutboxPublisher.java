package et.superapp.identity.adapter.out.messaging;

import et.superapp.identity.config.IdentityProperties;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.env.Environment;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.json.JsonMapper;

/**
 * Transactional outbox publisher: claims unpublished rows with FOR UPDATE SKIP LOCKED,
 * signs the canonical envelope with HMAC-SHA256, publishes to superapp.<eventType>
 * keyed by aggregate_id, and records published_at only after broker acknowledgement.
 */
@Component
public class OutboxPublisher {

    private static final Logger log = LoggerFactory.getLogger(OutboxPublisher.class);
    private static final Set<String> EPHEMERAL_ALLOWED_PROFILES = Set.of("dev", "test");
    private static final Set<String> STRICT_ENVS = Set.of("prod", "production", "staging", "stage");

    private final JdbcTemplate jdbc;
    private final KafkaTemplate<String, String> kafka;
    private final SecretKeySpec signingKey;
    private final boolean enabled;
    private final int batchSize;
    private final JsonMapper mapper = JsonMapper.builder().build();

    public OutboxPublisher(
            JdbcTemplate jdbc,
            KafkaTemplate<String, String> kafka,
            IdentityProperties properties,
            Environment environment,
            @Value("${identity.outbox.enabled:true}") boolean enabled,
            @Value("${identity.outbox.batch-size:50}") int batchSize) {
        this.jdbc = jdbc;
        this.kafka = kafka;
        this.enabled = enabled;
        this.batchSize = batchSize;
        this.signingKey = resolveSigningKey(properties, environment);
    }

    private SecretKeySpec resolveSigningKey(IdentityProperties properties, Environment environment) {
        String env = properties.environment() == null ? "" : properties.environment().trim().toLowerCase(Locale.ROOT);
        boolean allowEphemeral = Arrays.stream(environment.getActiveProfiles())
                .anyMatch(EPHEMERAL_ALLOWED_PROFILES::contains)
                && !STRICT_ENVS.contains(env);
        String configured = properties.crypto() == null ? null : properties.crypto().eventSigningKeyBase64();
        if (configured != null && !configured.isBlank()) {
            byte[] decoded = Base64.getDecoder().decode(configured);
            if (decoded.length < 32) {
                throw new IllegalStateException("EVENT_SIGNING_KEY must be at least 32 bytes");
            }
            return new SecretKeySpec(decoded, "HmacSHA256");
        }
        if (!allowEphemeral) {
            throw new IllegalStateException(
                    "EVENT_SIGNING_KEY must be configured from OpenBao outside explicit 'dev'/'test' profiles");
        }
        byte[] ephemeral = new byte[32];
        new SecureRandom().nextBytes(ephemeral);
        return new SecretKeySpec(ephemeral, "HmacSHA256");
    }

    @Scheduled(fixedDelayString = "${identity.outbox.poll-interval-ms:1000}")
    public void scheduledPublish() {
        if (!enabled) {
            return;
        }
        publishPendingBatch();
    }

    @Transactional
    public int publishPendingBatch() {
        List<OutboxRow> rows = jdbc.query("""
                SELECT id, aggregate_id, event_type, version, tenant_id, correlation_id,
                       request_id, payload::text AS payload_text, created_at
                FROM outbox_event
                WHERE published_at IS NULL
                ORDER BY created_at
                LIMIT ?
                FOR UPDATE SKIP LOCKED
                """, (rs, i) -> new OutboxRow(
                rs.getObject("id", UUID.class),
                rs.getObject("aggregate_id", UUID.class),
                rs.getString("event_type"),
                rs.getInt("version"),
                rs.getObject("tenant_id", UUID.class),
                rs.getObject("correlation_id", UUID.class),
                rs.getString("request_id"),
                rs.getString("payload_text"),
                rs.getTimestamp("created_at").toInstant()),
                batchSize);

        int published = 0;
        for (OutboxRow row : rows) {
            try {
                String envelopeJson = buildSignedEnvelope(row);
                String topic = "superapp." + row.eventType();
                kafka.send(topic, row.aggregateId().toString(), envelopeJson).get();
                jdbc.update("UPDATE outbox_event SET published_at = ? WHERE id = ?",
                        Timestamp.from(Instant.now()), row.id());
                published++;
            } catch (Exception ex) {
                log.warn("Outbox publish failed eventId={} type={} err={}",
                        row.id(), row.eventType(), ex.getClass().getSimpleName());
                jdbc.update("UPDATE outbox_event SET attempts = attempts + 1, last_error = ? WHERE id = ?",
                        ex.getClass().getSimpleName(), row.id());
            }
        }
        return published;
    }

    String buildSignedEnvelope(OutboxRow row) {
        Map<String, Object> envelope = new LinkedHashMap<>();
        envelope.put("eventId", row.id().toString());
        envelope.put("eventType", row.eventType());
        envelope.put("version", row.version());
        envelope.put("occurredAt", row.createdAt().toString());
        envelope.put("tenantId", row.tenantId().toString());
        envelope.put("correlationId", (row.correlationId() == null ? row.id() : row.correlationId()).toString());
        envelope.put("requestId", row.requestId() == null ? row.id().toString() : row.requestId());
        envelope.put("payload", mapper.readValue(row.payloadText(), Map.class));

        String unsigned = mapper.writeValueAsString(envelope);
        envelope.put("signature", sign(unsigned));
        return mapper.writeValueAsString(envelope);
    }

    private String sign(String data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(signingKey);
            byte[] sig = mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(sig);
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("Event signing failed", ex);
        }
    }

    record OutboxRow(
            UUID id,
            UUID aggregateId,
            String eventType,
            int version,
            UUID tenantId,
            UUID correlationId,
            String requestId,
            String payloadText,
            Instant createdAt) {}
}

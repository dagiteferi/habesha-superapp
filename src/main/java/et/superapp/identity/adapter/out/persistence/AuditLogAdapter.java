package et.superapp.identity.adapter.out.persistence;

import et.superapp.identity.application.port.out.AuditLogPort;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

@Component
public class AuditLogAdapter implements AuditLogPort {

    private final JdbcTemplate jdbc;

    public AuditLogAdapter(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public void record(String actor, String action, String target, String requestId, String result) {
        jdbc.update("""
                INSERT INTO audit_log (id, actor, action, target, request_id, result, at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                UUID.randomUUID(),
                actor == null ? "anonymous" : actor,
                action,
                target,
                requestId,
                result,
                Timestamp.from(Instant.now()));
    }
}

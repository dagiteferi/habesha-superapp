package et.superapp.identity;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

@ActiveProfiles("test")
@SpringBootTest(properties = {
        "identity.keycloak.enabled=false",
        "identity.outbox.enabled=false",
        "spring.kafka.bootstrap-servers=localhost:19092"
})
@Testcontainers
class MigrationIntegrationTest {

    @Container
    @ServiceConnection
    static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer("postgres:16-alpine");

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private Flyway flyway;

    @Test
    void migrationsApplyToEmptyDatabaseAndContainAllTables() {
        assertThat(flyway.info().applied()).hasSizeGreaterThanOrEqualTo(2);

        List<String> tables = jdbcTemplate.queryForList(
                "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'",
                String.class);

        assertThat(tables).contains(
                "outbox_event",
                "inbox_message",
                "idempotency_record",
                "audit_log",
                "user_account",
                "otp_challenge",
                "user_device",
                "otp_token",
                "user_session",
                "refresh_token",
                "revoked_token",
                "recovery_request",
                "staff_role_assignment");
    }

    @Test
    void migrationsUpgradeFromV1ToLatest() {
        try (PostgreSQLContainer freshDb = new PostgreSQLContainer("postgres:16-alpine")) {
            freshDb.start();
            Flyway v1 = Flyway.configure()
                    .dataSource(freshDb.getJdbcUrl(), freshDb.getUsername(), freshDb.getPassword())
                    .target("1")
                    .load();
            assertThat(v1.migrate().migrationsExecuted).isEqualTo(1);

            Flyway latest = Flyway.configure()
                    .dataSource(freshDb.getJdbcUrl(), freshDb.getUsername(), freshDb.getPassword())
                    .load();
            assertThat(latest.migrate().migrationsExecuted).isGreaterThanOrEqualTo(1);
        }
    }
}

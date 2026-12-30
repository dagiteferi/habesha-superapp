package et.superapp.identity;

import static org.assertj.core.api.Assertions.assertThat;

import et.superapp.identity.adapter.out.messaging.OutboxPublisher;
import et.superapp.identity.application.port.out.OutboxPort;
import et.superapp.identity.domain.event.UserRegisteredEvent;
import java.time.Duration;
import java.util.Collections;
import java.util.Properties;
import java.util.UUID;
import org.apache.kafka.clients.consumer.ConsumerConfig;
import org.apache.kafka.clients.consumer.ConsumerRecords;
import org.apache.kafka.clients.consumer.KafkaConsumer;
import org.apache.kafka.common.serialization.StringDeserializer;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.kafka.KafkaContainer;
import org.testcontainers.postgresql.PostgreSQLContainer;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

@ActiveProfiles("test")
@SpringBootTest(properties = {
        "identity.keycloak.enabled=false",
        "identity.outbox.enabled=false"
})
@Testcontainers
class OutboxKafkaIntegrationTest {

    @Container
    @ServiceConnection
    static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer("postgres:16-alpine");

    @Container
    static final KafkaContainer KAFKA = new KafkaContainer("apache/kafka:3.9.2");

    @DynamicPropertySource
    static void kafkaProps(DynamicPropertyRegistry registry) {
        registry.add("spring.kafka.bootstrap-servers", KAFKA::getBootstrapServers);
    }

    @Autowired
    private OutboxPort outbox;

    @Autowired
    private OutboxPublisher publisher;

    @Autowired
    private JdbcTemplate jdbc;

    private final JsonMapper mapper = JsonMapper.builder().build();

    @Test
    void publishesSignedEnvelopeToKafkaAndMarksRowPublished() {
        UUID userId = UUID.randomUUID();
        UUID tenantId = UUID.fromString("00000000-0000-0000-0000-000000000001");
        outbox.append(new UserRegisteredEvent(userId, "customer"), tenantId, userId, "req-outbox-1");

        int sent = publisher.publishPendingBatch();
        assertThat(sent).isEqualTo(1);

        Integer unpublished = jdbc.queryForObject(
                "SELECT COUNT(*) FROM outbox_event WHERE aggregate_id = ? AND published_at IS NULL",
                Integer.class, userId);
        assertThat(unpublished).isZero();

        // Calling again publishes nothing (no duplicate send from outbox)
        assertThat(publisher.publishPendingBatch()).isZero();

        Properties props = new Properties();
        props.put(ConsumerConfig.BOOTSTRAP_SERVERS_CONFIG, KAFKA.getBootstrapServers());
        props.put(ConsumerConfig.GROUP_ID_CONFIG, "outbox-it-" + UUID.randomUUID());
        props.put(ConsumerConfig.AUTO_OFFSET_RESET_CONFIG, "earliest");
        props.put(ConsumerConfig.KEY_DESERIALIZER_CLASS_CONFIG, StringDeserializer.class.getName());
        props.put(ConsumerConfig.VALUE_DESERIALIZER_CLASS_CONFIG, StringDeserializer.class.getName());

        try (KafkaConsumer<String, String> consumer = new KafkaConsumer<>(props)) {
            consumer.subscribe(Collections.singletonList("superapp.user.registered"));
            ConsumerRecords<String, String> records = consumer.poll(Duration.ofSeconds(10));
            assertThat(records.count()).isGreaterThanOrEqualTo(1);

            var rec = records.iterator().next();
            assertThat(rec.key()).isEqualTo(userId.toString());
            JsonNode env = mapper.readTree(rec.value());
            assertThat(env.path("eventType").asString()).isEqualTo("user.registered");
            assertThat(env.path("version").asInt()).isEqualTo(1);
            assertThat(env.path("tenantId").asString()).isEqualTo(tenantId.toString());
            assertThat(env.path("requestId").asString()).isEqualTo("req-outbox-1");
            assertThat(env.path("signature").asString()).isNotBlank();
            assertThat(env.path("payload").path("userId").asString()).isEqualTo(userId.toString());
            assertThat(env.path("payload").path("kind").asString()).isEqualTo("customer");
            // Ensure no PII leaked
            assertThat(rec.value()).doesNotContain("+251");
        }
    }
}

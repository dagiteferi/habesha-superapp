package et.superapp.identity.adapter.out.provider.sms;

import et.superapp.identity.application.port.out.SmsSenderPort;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

/**
 * In-memory fake SMS sender for explicit {@code dev} and {@code test} profiles only.
 * Follows docs/mocks/sms.md test suffixes:
 * - ending in 0002 -> rejected
 * - ending in 0003 -> simulated timeout
 * - all others -> accepted
 */
@Component
@Profile({"dev", "test"})
@ConditionalOnProperty(name = "identity.sms.mode", havingValue = "fake")
public class FakeSmsSenderAdapter implements SmsSenderPort {

    private final Map<String, List<SentMessage>> inbox = new ConcurrentHashMap<>();

    @Override
    public SmsDeliveryResult send(String phone, String text, String clientRef) {
        if (phone != null && phone.endsWith("0002")) {
            return SmsDeliveryResult.rejected("provider_rejected");
        }
        if (phone != null && phone.endsWith("0003")) {
            return SmsDeliveryResult.rejected("provider_timeout");
        }
        String ref = "fake-sms-" + UUID.randomUUID();
        inbox.computeIfAbsent(phone, k -> Collections.synchronizedList(new ArrayList<>()))
                .add(new SentMessage(text, ref, clientRef, Instant.now()));
        return SmsDeliveryResult.ok(ref);
    }

    public List<SentMessage> messagesFor(String phone) {
        return List.copyOf(inbox.getOrDefault(phone, List.of()));
    }

    public void clear() {
        inbox.clear();
    }

    public record SentMessage(String text, String providerRef, String clientRef, Instant receivedAt) {}
}

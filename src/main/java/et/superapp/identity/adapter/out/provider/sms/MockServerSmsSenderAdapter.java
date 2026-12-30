package et.superapp.identity.adapter.out.provider.sms;

import et.superapp.identity.application.port.out.SmsSenderPort;
import et.superapp.identity.config.IdentityProperties;
import java.time.Duration;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.MediaType;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

/** Calls POST /mock/sms/messages (or compatible SMS gateway) with strict timeouts. Never logs text or phone. */
@Component
@ConditionalOnProperty(name = "identity.sms.mode", havingValue = "http", matchIfMissing = true)
public class MockServerSmsSenderAdapter implements SmsSenderPort {

    private static final Logger log = LoggerFactory.getLogger(MockServerSmsSenderAdapter.class);
    private static final ParameterizedTypeReference<Map<String, Object>> MAP_TYPE =
            new ParameterizedTypeReference<>() {};

    private final RestClient restClient;

    public MockServerSmsSenderAdapter(IdentityProperties properties) {
        IdentityProperties.Sms sms = properties.sms();
        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout(Duration.ofMillis(Math.max(200, sms.connectTimeoutMs())));
        factory.setReadTimeout(Duration.ofMillis(Math.max(200, sms.readTimeoutMs())));
        this.restClient = RestClient.builder()
                .baseUrl(sms.providerUrl())
                .requestFactory(factory)
                .build();
    }

    @Override
    public SmsDeliveryResult send(String phone, String text, String clientRef) {
        try {
            Map<String, Object> response = restClient.post()
                    .uri("/mock/sms/messages")
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(Map.of("to", phone, "text", text, "clientRef", clientRef))
                    .retrieve()
                    .body(MAP_TYPE);
            if (response == null) {
                return SmsDeliveryResult.rejected("empty_response");
            }
            String status = String.valueOf(response.getOrDefault("status", ""));
            if (!"accepted".equalsIgnoreCase(status)) {
                return SmsDeliveryResult.rejected("status_" + status);
            }
            String providerRef = String.valueOf(response.getOrDefault("providerRef", ""));
            return SmsDeliveryResult.ok(providerRef);
        } catch (RestClientException ex) {
            log.warn("SMS provider request failed clientRef={} type={}", clientRef, ex.getClass().getSimpleName());
            return SmsDeliveryResult.rejected("provider_unavailable");
        }
    }
}

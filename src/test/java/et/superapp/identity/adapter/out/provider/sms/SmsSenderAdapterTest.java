package et.superapp.identity.adapter.out.provider.sms;

import static org.assertj.core.api.Assertions.assertThat;

import com.sun.net.httpserver.HttpServer;
import et.superapp.identity.application.port.out.SmsSenderPort;
import et.superapp.identity.config.IdentityProperties;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class SmsSenderAdapterTest {

    @Test
    void fakeSmsSenderFollowsMockBehavior() {
        FakeSmsSenderAdapter fake = new FakeSmsSenderAdapter();
        assertThat(fake.send("+251911000001", "Your code is 123456", "ref-1").accepted()).isTrue();
        assertThat(fake.messagesFor("+251911000001")).hasSize(1);
        assertThat(fake.send("+251911000002", "Your code is 123456", "ref-2").accepted()).isFalse();
        assertThat(fake.send("+251911000003", "Your code is 123456", "ref-3").accepted()).isFalse();
    }

    @Test
    void httpSmsSenderHandlesAcceptedRejectedAndTimeout() throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress(0), 0);
        server.createContext("/mock/sms/messages", exchange -> {
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            if (body.contains("0003")) {
                try {
                    Thread.sleep(800);
                } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                }
            }
            String resp = body.contains("0002")
                    ? "{\"providerRef\":\"mock-2\",\"status\":\"rejected\"}"
                    : "{\"providerRef\":\"mock-1\",\"status\":\"accepted\"}";
            byte[] bytes = resp.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(bytes);
            }
        });
        server.start();
        try {
            int port = server.getAddress().getPort();
            IdentityProperties props = new IdentityProperties(
                    "test", UUID.randomUUID(), 300, 300, 3, 5, 15, 900, 604800, 120, 180, 24,
                    new IdentityProperties.RateLimit(5, 5),
                    new IdentityProperties.Sms("http", "http://localhost:" + port, 250, 250),
                    null, null, null, null);
            MockServerSmsSenderAdapter adapter = new MockServerSmsSenderAdapter(props);

            SmsSenderPort.SmsDeliveryResult ok = adapter.send("+251911000001", "Your code is 111111", "c1");
            assertThat(ok.accepted()).isTrue();
            assertThat(ok.providerRef()).isEqualTo("mock-1");

            SmsSenderPort.SmsDeliveryResult rejected = adapter.send("+251911000002", "Your code is 222222", "c2");
            assertThat(rejected.accepted()).isFalse();

            SmsSenderPort.SmsDeliveryResult timedOut = adapter.send("+251911000003", "Your code is 333333", "c3");
            assertThat(timedOut.accepted()).isFalse();
        } finally {
            server.stop(0);
        }
    }
}

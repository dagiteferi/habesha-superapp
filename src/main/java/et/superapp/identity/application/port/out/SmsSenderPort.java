package et.superapp.identity.application.port.out;

import java.util.UUID;

/** Strategy port for SMS delivery. No raw code is logged by callers or adapters. */
public interface SmsSenderPort {
    SmsDeliveryResult send(String phone, String text, String clientRef);

    record SmsDeliveryResult(boolean accepted, String providerRef, String failureReason) {
        public static SmsDeliveryResult ok(String providerRef) {
            return new SmsDeliveryResult(true, providerRef, null);
        }

        public static SmsDeliveryResult rejected(String reason) {
            return new SmsDeliveryResult(false, null, reason);
        }
    }

    static String newClientRef(UUID challengeId) {
        return "otp-" + challengeId;
    }
}

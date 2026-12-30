package et.superapp.identity.application.port.out;

public interface AuditLogPort {
    void record(String actor, String action, String target, String requestId, String result);
}

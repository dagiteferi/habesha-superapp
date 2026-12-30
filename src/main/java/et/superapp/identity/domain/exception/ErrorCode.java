package et.superapp.identity.domain.exception;

public enum ErrorCode {
    BAD_REQUEST(400, "Bad request"),
    AUTHENTICATION_REQUIRED(401, "Missing, wrong or expired credentials"),
    FORBIDDEN(403, "Permission missing"),
    DEVICE_NOT_TRUSTED(403, "New device needs a code"),
    SELF_APPROVAL(403, "The same person cannot approve"),
    NOT_FOUND(404, "Missing, or not yours"),
    CONFLICT(409, "Current state does not allow it"),
    PHONE_IN_USE(409, "Phone already registered"),
    REFRESH_IN_FLIGHT(409, "Another refresh is running"),
    WAITING_PERIOD(409, "Recovery waiting period not over"),
    VALIDATION_FAILED(422, "Validation failed"),
    CODE_INVALID(422, "Wrong code"),
    CODE_EXPIRED(422, "Code is too old"),
    RATE_LIMITED(429, "Too many requests"),
    ACCOUNT_LOCKED(429, "Too many failures"),
    DEPENDENCY_UNAVAILABLE(503, "A needed service is down");

    private final int httpStatus;
    private final String defaultMessage;

    ErrorCode(int httpStatus, String defaultMessage) {
        this.httpStatus = httpStatus;
        this.defaultMessage = defaultMessage;
    }

    public int httpStatus() {
        return httpStatus;
    }

    public String defaultMessage() {
        return defaultMessage;
    }
}

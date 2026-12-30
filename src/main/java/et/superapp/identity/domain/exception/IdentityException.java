package et.superapp.identity.domain.exception;

import java.util.List;

public class IdentityException extends RuntimeException {
    private final ErrorCode code;
    private final List<ErrorDetail> details;

    public IdentityException(ErrorCode code) {
        this(code, code.defaultMessage(), List.of());
    }

    public IdentityException(ErrorCode code, String message) {
        this(code, message, List.of());
    }

    public IdentityException(ErrorCode code, String message, List<ErrorDetail> details) {
        super(message);
        this.code = code;
        this.details = List.copyOf(details);
    }

    public ErrorCode code() {
        return code;
    }

    public List<ErrorDetail> details() {
        return details;
    }

    public record ErrorDetail(String field, String issue) {}
}

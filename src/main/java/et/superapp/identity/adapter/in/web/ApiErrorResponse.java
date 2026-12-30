package et.superapp.identity.adapter.in.web;

import java.time.Instant;
import java.util.List;

public record ApiErrorResponse(
        boolean success,
        ErrorBody error,
        String requestId,
        Instant timestamp,
        String path) {

    public static ApiErrorResponse of(
            String code, String message, List<ErrorDetail> details, String requestId, String path) {
        return new ApiErrorResponse(
                false,
                new ErrorBody(code, message, details == null ? List.of() : details),
                requestId,
                Instant.now(),
                path);
    }

    public record ErrorBody(String code, String message, List<ErrorDetail> details) {}
    public record ErrorDetail(String field, String issue) {}
}

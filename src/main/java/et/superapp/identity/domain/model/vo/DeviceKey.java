package et.superapp.identity.domain.model.vo;

import et.superapp.identity.domain.exception.ErrorCode;
import et.superapp.identity.domain.exception.IdentityException;

public record DeviceKey(String value) {
    public DeviceKey {
        if (value == null || value.isBlank() || value.length() > 100) {
            throw new IdentityException(ErrorCode.VALIDATION_FAILED, "Device key must be 1-100 characters");
        }
    }
}

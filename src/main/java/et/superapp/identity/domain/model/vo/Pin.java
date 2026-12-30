package et.superapp.identity.domain.model.vo;

import et.superapp.identity.domain.exception.ErrorCode;
import et.superapp.identity.domain.exception.IdentityException;
import java.util.regex.Pattern;

public record Pin(String value) {
    private static final Pattern SIX_DIGITS = Pattern.compile("^[0-9]{6}$");

    public Pin {
        if (value == null || !SIX_DIGITS.matcher(value).matches()) {
            throw new IdentityException(ErrorCode.VALIDATION_FAILED, "PIN must be 6 digits");
        }
    }

    @Override
    public String toString() {
        return "******";
    }
}

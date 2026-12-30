package et.superapp.identity.domain.model.vo;

import et.superapp.identity.domain.exception.ErrorCode;
import et.superapp.identity.domain.exception.IdentityException;
import java.util.regex.Pattern;

public record PhoneNumber(String value) {
    private static final Pattern ETHIOPIA_PHONE = Pattern.compile("^\\+251[0-9]{9}$");

    public PhoneNumber {
        if (value == null || !ETHIOPIA_PHONE.matcher(value).matches()) {
            throw new IdentityException(ErrorCode.VALIDATION_FAILED, "Phone must be +251 followed by 9 digits");
        }
    }

    public String masked() {
        return "+251*****" + value.substring(value.length() - 4);
    }

    @Override
    public String toString() {
        return masked();
    }
}

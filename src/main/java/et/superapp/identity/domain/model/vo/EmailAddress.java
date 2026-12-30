package et.superapp.identity.domain.model.vo;

import et.superapp.identity.domain.exception.ErrorCode;
import et.superapp.identity.domain.exception.IdentityException;
import java.util.Locale;
import java.util.regex.Pattern;

public record EmailAddress(String value) {
    private static final Pattern BASIC_EMAIL = Pattern.compile("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$");

    public EmailAddress {
        if (value == null || !BASIC_EMAIL.matcher(value.trim()).matches()) {
            throw new IdentityException(ErrorCode.VALIDATION_FAILED, "Email must be valid");
        }
        value = value.trim().toLowerCase(Locale.ROOT);
    }

    @Override
    public String toString() {
        return "***@***";
    }
}

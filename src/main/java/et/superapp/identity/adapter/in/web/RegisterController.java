package et.superapp.identity.adapter.in.web;

import et.superapp.identity.application.usecase.RegistrationService;
import et.superapp.identity.domain.model.Language;
import et.superapp.identity.domain.model.vo.DeviceKey;
import et.superapp.identity.domain.model.vo.Pin;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/v1/auth")
public class RegisterController {

    private final RegistrationService registrationService;

    public RegisterController(RegistrationService registrationService) {
        this.registrationService = registrationService;
    }

    @PostMapping("/register")
    public ResponseEntity<RegisterResponse> register(
            @Valid @RequestBody RegisterRequest request,
            HttpServletRequest servletRequest) {
        String requestId = String.valueOf(servletRequest.getAttribute(RequestIdFilter.ATTR));
        RegistrationService.RegistrationResult result = registrationService.register(
                request.otpToken(),
                new Pin(request.pin()),
                new DeviceKey(request.deviceKey()),
                request.language(),
                requestId);
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(new RegisterResponse(
                        result.userId(), result.accessToken(), result.refreshToken(), result.expiresIn()));
    }

    public record RegisterRequest(
            @NotBlank String otpToken,
            @NotBlank String pin,
            @NotBlank String deviceKey,
            @NotNull Language language) {}

    public record RegisterResponse(
            UUID userId,
            String accessToken,
            String refreshToken,
            int expiresIn) {}
}

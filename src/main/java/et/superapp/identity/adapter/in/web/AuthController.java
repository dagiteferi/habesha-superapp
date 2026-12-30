package et.superapp.identity.adapter.in.web;

import et.superapp.identity.application.usecase.AuthService;
import et.superapp.identity.domain.model.vo.DeviceKey;
import et.superapp.identity.domain.model.vo.PhoneNumber;
import et.superapp.identity.domain.model.vo.Pin;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/v1/auth")
public class AuthController {

    private final AuthService authService;

    public AuthController(AuthService authService) {
        this.authService = authService;
    }

    @PostMapping("/token")
    public AuthService.TokenPairResponse login(
            @Valid @RequestBody LoginRequest request, HttpServletRequest servletRequest) {
        String requestId = String.valueOf(servletRequest.getAttribute(RequestIdFilter.ATTR));
        return authService.login(
                new PhoneNumber(request.phone()),
                new Pin(request.pin()),
                new DeviceKey(request.deviceKey()),
                requestId);
    }

    @PostMapping("/refresh")
    public AuthService.TokenPairResponse refresh(
            @Valid @RequestBody RefreshRequest request, HttpServletRequest servletRequest) {
        String requestId = String.valueOf(servletRequest.getAttribute(RequestIdFilter.ATTR));
        return authService.refresh(request.refreshToken(), requestId);
    }

    @PostMapping("/logout")
    public ResponseEntity<Void> logout(
            @AuthenticationPrincipal AuthenticatedPrincipal principal,
            HttpServletRequest servletRequest) {
        String requestId = String.valueOf(servletRequest.getAttribute(RequestIdFilter.ATTR));
        authService.logout(principal.userId(), principal.sessionId(), requestId);
        return ResponseEntity.noContent().build();
    }

    public record LoginRequest(
            @NotBlank String phone,
            @NotBlank String pin,
            @NotBlank String deviceKey) {}

    public record RefreshRequest(@NotBlank String refreshToken) {}
}

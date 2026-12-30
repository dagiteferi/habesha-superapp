package et.superapp.identity.adapter.in.web;

import et.superapp.identity.application.usecase.DeviceSessionService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import java.util.List;
import java.util.UUID;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class DeviceSessionController {

    private final DeviceSessionService service;

    public DeviceSessionController(DeviceSessionService service) {
        this.service = service;
    }

    @GetMapping("/v1/me")
    public DeviceSessionService.MeView getMe(@AuthenticationPrincipal AuthenticatedPrincipal principal) {
        return service.getMe(principal.userId());
    }

    @GetMapping("/v1/me/devices")
    public ItemsResponse<DeviceSessionService.DeviceView> listDevices(
            @AuthenticationPrincipal AuthenticatedPrincipal principal) {
        return new ItemsResponse<>(service.listDevices(principal.userId()));
    }

    @DeleteMapping("/v1/me/devices/{id}")
    public ResponseEntity<Void> removeDevice(
            @AuthenticationPrincipal AuthenticatedPrincipal principal,
            @PathVariable UUID id,
            HttpServletRequest servletRequest) {
        String requestId = String.valueOf(servletRequest.getAttribute(RequestIdFilter.ATTR));
        service.removeDevice(principal.userId(), id, requestId);
        return ResponseEntity.noContent().build();
    }

    @GetMapping("/v1/auth/sessions")
    public ItemsResponse<DeviceSessionService.SessionView> listSessions(
            @AuthenticationPrincipal AuthenticatedPrincipal principal) {
        return new ItemsResponse<>(service.listSessions(principal.userId(), principal.sessionId()));
    }

    @DeleteMapping("/v1/auth/sessions/{id}")
    public ResponseEntity<Void> revokeSession(
            @AuthenticationPrincipal AuthenticatedPrincipal principal,
            @PathVariable UUID id,
            HttpServletRequest servletRequest) {
        String requestId = String.valueOf(servletRequest.getAttribute(RequestIdFilter.ATTR));
        service.revokeSession(principal.userId(), id, requestId);
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/v1/auth/step-up")
    public DeviceSessionService.StepUpResult stepUp(
            @AuthenticationPrincipal AuthenticatedPrincipal principal,
            @Valid @RequestBody StepUpRequest request,
            HttpServletRequest servletRequest) {
        String requestId = String.valueOf(servletRequest.getAttribute(RequestIdFilter.ATTR));
        return service.issueStepUp(
                principal.userId(),
                principal.sessionId(),
                request.pin(),
                request.code(),
                request.amountSantim(),
                request.reference(),
                requestId);
    }

    public record ItemsResponse<T>(List<T> items) {}

    public record StepUpRequest(
            String pin,
            String code,
            @NotNull @Min(0) Long amountSantim,
            @NotBlank String reference) {}
}

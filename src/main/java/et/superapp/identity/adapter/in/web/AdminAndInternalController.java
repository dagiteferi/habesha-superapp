package et.superapp.identity.adapter.in.web;

import et.superapp.identity.application.usecase.AdminAndInternalService;
import et.superapp.identity.domain.model.UserStatus;
import et.superapp.identity.domain.model.vo.EmailAddress;
import et.superapp.identity.domain.model.vo.PhoneNumber;
import et.superapp.identity.domain.model.vo.Pin;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class AdminAndInternalController {

    private final AdminAndInternalService service;

    public AdminAndInternalController(AdminAndInternalService service) {
        this.service = service;
    }

    @PostMapping("/v1/auth/pin/reset")
    public ResponseEntity<Void> resetPin(
            @Valid @RequestBody PinResetRequest request,
            HttpServletRequest servletRequest) {
        service.resetPin(
                request.otpToken(),
                new Pin(request.newPin()),
                request.recoveryId(),
                reqId(servletRequest));
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/v1/staff/users")
    public ResponseEntity<CreateStaffResponse> createStaff(
            @AuthenticationPrincipal AuthenticatedPrincipal principal,
            @Valid @RequestBody CreateStaffRequest request,
            HttpServletRequest servletRequest) {
        UUID userId = service.createStaffUser(
                principal.userId(),
                new EmailAddress(request.email()),
                request.roles(),
                reqId(servletRequest));
        return ResponseEntity.status(HttpStatus.CREATED).body(new CreateStaffResponse(userId));
    }

    @PutMapping("/v1/staff/users/{id}/roles")
    public ResponseEntity<Void> updateStaffRoles(
            @AuthenticationPrincipal AuthenticatedPrincipal principal,
            @PathVariable UUID id,
            @Valid @RequestBody UpdateRolesRequest request,
            HttpServletRequest servletRequest) {
        service.updateStaffRoles(principal.userId(), id, request.roles(), reqId(servletRequest));
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/v1/users/lookup")
    public AdminAndInternalService.UserLookupView lookup(@Valid @RequestBody PhoneLookupRequest request) {
        return service.lookupByPhone(new PhoneNumber(request.phone()));
    }

    @GetMapping("/v1/users/{userId}/contact")
    public AdminAndInternalService.UserContactView contact(@PathVariable UUID userId) {
        return service.getContact(userId);
    }

    @GetMapping("/v1/users/by-party/{partyId}")
    public UsersByPartyResponse byParty(@PathVariable UUID partyId) {
        return new UsersByPartyResponse(service.findByParty(partyId));
    }

    @PutMapping("/v1/users/{userId}/party")
    public ResponseEntity<Void> linkParty(
            @AuthenticationPrincipal AuthenticatedPrincipal principal,
            @PathVariable UUID userId,
            @Valid @RequestBody LinkPartyRequest request,
            HttpServletRequest servletRequest) {
        service.linkParty(actor(principal), userId, request.partyRef(), reqId(servletRequest));
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/v1/users/{userId}/status")
    public ResponseEntity<Void> changeStatus(
            @AuthenticationPrincipal AuthenticatedPrincipal principal,
            @PathVariable UUID userId,
            @Valid @RequestBody ChangeStatusRequest request,
            HttpServletRequest servletRequest) {
        service.changeStatus(actor(principal), userId, request.status(), request.reason(), reqId(servletRequest));
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/v1/users/pin/verify")
    public AdminAndInternalService.UssdVerifyView verifyUssdPin(
            @Valid @RequestBody UssdPinRequest request,
            HttpServletRequest servletRequest) {
        return service.verifyUssdPin(
                new PhoneNumber(request.phone()),
                new Pin(request.pin()),
                request.channel(),
                reqId(servletRequest));
    }

    private String reqId(HttpServletRequest req) {
        return String.valueOf(req.getAttribute(RequestIdFilter.ATTR));
    }

    private String actor(AuthenticatedPrincipal principal) {
        return principal == null || principal.userId() == null ? "service" : principal.userId().toString();
    }

    public record PinResetRequest(@NotBlank String otpToken, @NotBlank String newPin, @NotNull UUID recoveryId) {}
    public record CreateStaffRequest(@NotBlank String email, @NotEmpty List<String> roles) {}
    public record CreateStaffResponse(UUID userId) {}
    public record UpdateRolesRequest(@NotEmpty List<String> roles) {}
    public record PhoneLookupRequest(@NotBlank String phone) {}
    public record UsersByPartyResponse(List<AdminAndInternalService.UserPartyItem> userIds) {}
    public record LinkPartyRequest(@NotNull UUID partyRef) {}
    public record ChangeStatusRequest(@NotNull UserStatus status, @NotBlank String reason) {}
    public record UssdPinRequest(@NotBlank String phone, @NotBlank String pin, @NotBlank String channel) {}
}

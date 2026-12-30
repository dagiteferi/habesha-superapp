package et.superapp.identity.adapter.in.web;

import et.superapp.identity.application.usecase.OtpService;
import et.superapp.identity.domain.model.OtpPurpose;
import et.superapp.identity.domain.model.vo.DeviceKey;
import et.superapp.identity.domain.model.vo.OtpCode;
import et.superapp.identity.domain.model.vo.PhoneNumber;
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
@RequestMapping("/v1/auth/otp")
public class OtpController {

    private final OtpService otpService;

    public OtpController(OtpService otpService) {
        this.otpService = otpService;
    }

    @PostMapping
    public ResponseEntity<OtpAcceptedResponse> requestOtp(@Valid @RequestBody OtpRequest request) {
        OtpService.OtpAccepted result = otpService.requestOtp(
                new PhoneNumber(request.phone()),
                request.purpose(),
                new DeviceKey(request.deviceKey()));
        return ResponseEntity.status(HttpStatus.ACCEPTED)
                .body(new OtpAcceptedResponse(result.challengeId(), result.expiresInSeconds()));
    }

    @PostMapping("/verify")
    public OtpVerifiedResponse verifyOtp(@Valid @RequestBody OtpVerifyRequest request) {
        OtpService.OtpVerified result = otpService.verifyOtp(
                request.challengeId(),
                new OtpCode(request.code()));
        return new OtpVerifiedResponse(result.otpToken(), result.expiresInSeconds());
    }

    public record OtpRequest(
            @NotBlank String phone,
            @NotNull OtpPurpose purpose,
            @NotBlank String deviceKey) {}

    public record OtpAcceptedResponse(UUID challengeId, int expiresInSeconds) {}

    public record OtpVerifyRequest(
            @NotNull UUID challengeId,
            @NotBlank String code) {}

    public record OtpVerifiedResponse(String otpToken, int expiresInSeconds) {}
}

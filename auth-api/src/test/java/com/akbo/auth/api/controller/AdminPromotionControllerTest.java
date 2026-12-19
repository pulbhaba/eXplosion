package com.akbo.auth.api.controller;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import com.akbo.auth.api.service.RoleUpdateRequestService;
import com.akbo.auth.dto.RoleUpdateRequestDto;
import com.akbo.auth.dto.RoleUpdateRequestResolutionDto;
import com.akbo.auth.dto.RoleUpdateRequestStatus;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;

import java.util.List;

@ExtendWith(MockitoExtension.class)
class AdminPromotionControllerTest {

    @Mock private RoleUpdateRequestService roleUpdateRequestService;

    @InjectMocks private AdminPromotionController controller;

    @Test
    void listPromotionRequests_delegatesWithStatusFilter() {
        RoleUpdateRequestDto dto = new RoleUpdateRequestDto();
        when(roleUpdateRequestService.listRequests(RoleUpdateRequestStatus.PENDING))
                .thenReturn(List.of(dto));

        ResponseEntity<List<RoleUpdateRequestDto>> response =
                controller.listPromotionRequests(RoleUpdateRequestStatus.PENDING);

        assertEquals(List.of(dto), response.getBody());
    }

    @Test
    void approvePromotionRequest_usesAuthenticatedAdminSubject() {
        Authentication admin = admin("admin");
        RoleUpdateRequestResolutionDto resolution = new RoleUpdateRequestResolutionDto();
        resolution.setReason("reviewed");
        RoleUpdateRequestDto dto = new RoleUpdateRequestDto();
        dto.setStatus(RoleUpdateRequestStatus.APPROVED);
        when(roleUpdateRequestService.approveRequest(eq(12L), eq("admin"), eq(resolution)))
                .thenReturn(dto);

        ResponseEntity<RoleUpdateRequestDto> response =
                controller.approvePromotionRequest(12L, admin, resolution);

        assertEquals(RoleUpdateRequestStatus.APPROVED, response.getBody().getStatus());
    }

    @Test
    void rejectPromotionRequest_usesEmptyResolutionWhenBodyIsMissing() {
        Authentication admin = admin("admin");
        RoleUpdateRequestDto dto = new RoleUpdateRequestDto();
        dto.setStatus(RoleUpdateRequestStatus.REJECTED);
        when(roleUpdateRequestService.rejectRequest(eq(12L), eq("admin"), any())).thenReturn(dto);

        ResponseEntity<RoleUpdateRequestDto> response =
                controller.rejectPromotionRequest(12L, admin, null);

        assertEquals(RoleUpdateRequestStatus.REJECTED, response.getBody().getStatus());
        verify(roleUpdateRequestService).rejectRequest(eq(12L), eq("admin"), any());
    }

    private Authentication admin(final String username) {
        return new TestingAuthenticationToken(username, "n/a", "ROLE_ADMIN");
    }
}

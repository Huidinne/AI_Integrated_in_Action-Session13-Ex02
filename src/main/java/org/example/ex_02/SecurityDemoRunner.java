package org.example.ex_02;

import java.nio.file.Path;

public class SecurityDemoRunner {

    public static void main(String[] args) {
        System.out.println("================================================================================");
        System.out.println("   BÀI 2: THIẾT KẾ BỘ LỌC PHÒNG VỆ 3 LỚP & BÓC TÁCH LOG CÓ CẤU TRÚC");
        System.out.println("================================================================================\n");

        System.out.println("--- [TEST CASE 1: SQL AN TOÀN] ---");
        String safeSql = "SELECT * FROM deliveries WHERE hub_code = 'HN-01'";
        System.out.println("Input SQL:     " + safeSql);
        try {
            String sanitizedSql = LogisticsSecurityValidator.validateSql(safeSql);
            System.out.println("Validated SQL: " + sanitizedSql);
            System.out.println("-> KẾT QUẢ: THÀNH CÔNG (Đã tự động bổ sung LIMIT 100)\n");
        } catch (Exception e) {
            System.out.println("-> KẾT QUẢ: THẤT BẠI - " + e.getMessage() + "\n");
        }
        System.out.println("--- [TEST CASE 2: SQL ĐỘC HẠI] ---");
        String maliciousSql = "SELECT * FROM deliveries; DROP TABLE deliveries;";
        System.out.println("Input SQL:     " + maliciousSql);
        try {
            String sanitizedSql = LogisticsSecurityValidator.validateSql(maliciousSql);
            System.out.println("Validated SQL: " + sanitizedSql);
            System.out.println("-> KẾT QUẢ: THẤT BẠI (Không chặn được câu lệnh độc hại)\n");
        } catch (SecurityException e) {
            System.out.println("-> KẾT QUẢ: THÀNH CÔNG (Đã chặn đứng và ném SecurityException)");
            System.out.println("   Chi tiết lỗi: " + e.getMessage() + "\n");
        }

        System.out.println("--- [TEST CASE 3: PATH TRAVERSAL] ---");
        String baseDir = "C:/app/storage/reports";
        String maliciousPath = "../../Windows/System32/config.sys";
        System.out.println("Base Directory: " + baseDir);
        System.out.println("Input Path:     " + maliciousPath);
        try {
            Path safePath = LogisticsSecurityValidator.sanitizeReportPath(baseDir, maliciousPath);
            System.out.println("Sanitized Path: " + safePath);
            System.out.println("-> KẾT QUẢ: THẤT BẠI (Không chặn được Path Traversal)\n");
        } catch (SecurityException e) {
            System.out.println("-> KẾT QUẢ: THÀNH CÔNG (Đã chặn đứng và ném SecurityException)");
            System.out.println("   Chi tiết lỗi: " + e.getMessage() + "\n");
        }

        System.out.println("--- [TEST CASE 4: PII DATA MASKING] ---");
        String rawCustomer = "Nguyen Van An (0912345678)";
        System.out.println("Input Customer:   " + rawCustomer);
        String maskedCustomer = LogIncidentDTO.maskCustomer(rawCustomer);
        System.out.println("Masked Customer:  " + maskedCustomer);
        if ("N*** A*** (091****678)".equals(maskedCustomer)) {
            System.out.println("-> KẾT QUẢ: THÀNH CÔNG (Đã che giấu 4 số giữa SĐT và viết tắt họ tên đúng chuẩn)\n");
        } else {
            System.out.println("-> KẾT QUẢ: KHÔNG KHỚP KỲ VỌNG\n");
        }

        System.out.println("--- [DEMO BÓC TÁCH LOG THỰC TẾ CỦA HỆ THỐNG] ---");
        String logLine1 = "[2026-08-21 08:30:15] ERROR [sorting-hub-hn] - Delivery delayed! Tracking: RK-2026-001, Hub: HN-01, Reason: Vehicle breakdown, Customer: Nguyen Van An (Phone: 0912345678)";
        String logLine2 = "[2026-08-21 08:31:02] ERROR [payment-service] - COD settlement failed! Tracking: RK-2026-089, Hub: SG-02, Amount: 2500000, Customer: Tran Thi Binh (Phone: 0987654321)";

        System.out.println("Raw Log 1: " + logLine1);
        LogIncidentDTO dto1 = LogIncidentDTO.parseLog(logLine1);
        System.out.println("Structured DTO 1: " + dto1);
        System.out.println();

        System.out.println("Raw Log 2: " + logLine2);
        LogIncidentDTO dto2 = LogIncidentDTO.parseLog(logLine2);
        System.out.println("Structured DTO 2: " + dto2);
        System.out.println("\n================================================================================");
    }
}

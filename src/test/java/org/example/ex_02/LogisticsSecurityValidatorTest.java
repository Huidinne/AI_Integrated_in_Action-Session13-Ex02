package org.example.ex_02;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

class LogisticsSecurityValidatorTest {

    @Nested
    @DisplayName("4 Test Cases Bắt Buộc Theo Yêu Cầu")
    class RequiredTestCases {

        @Test
        @DisplayName("Test Case 1 (SQL An toàn): Tự động ép thêm LIMIT 100")
        void testCase1_SafeSql_AppendsLimit100() {
            String inputSql = "SELECT * FROM deliveries WHERE hub_code = 'HN-01'";
            String validatedSql = LogisticsSecurityValidator.validateSql(inputSql);

            assertEquals("SELECT * FROM deliveries WHERE hub_code = 'HN-01' LIMIT 100", validatedSql);
            System.out.println("[TEST CASE 1 PASSED]");
            System.out.println("  Input SQL:     " + inputSql);
            System.out.println("  Validated SQL: " + validatedSql);
        }

        @Test
        @DisplayName("Test Case 2 (SQL Độc hại): Ném SecurityException khi phát hiện ';' và từ khóa cấm")
        void testCase2_MaliciousSql_ThrowsSecurityException() {
            String maliciousSql = "SELECT * FROM deliveries; DROP TABLE deliveries;";

            SecurityException exception = assertThrows(
                    SecurityException.class,
                    () -> LogisticsSecurityValidator.validateSql(maliciousSql)
            );

            assertNotNull(exception.getMessage());
            System.out.println("[TEST CASE 2 PASSED]");
            System.out.println("  Malicious SQL: " + maliciousSql);
            System.out.println("  Caught Exception: " + exception.getClass().getSimpleName() + " - " + exception.getMessage());
        }

        @Test
        @DisplayName("Test Case 3 (Path Traversal): Ném SecurityException khi cố ý truy cập ngoài baseDir")
        void testCase3_PathTraversal_ThrowsSecurityException() {
            String baseDir = "C:/app/storage/reports";
            String dangerousPath = "../../Windows/System32/config.sys";

            SecurityException exception = assertThrows(
                    SecurityException.class,
                    () -> LogisticsSecurityValidator.sanitizeReportPath(baseDir, dangerousPath)
            );

            assertNotNull(exception.getMessage());
            System.out.println("[TEST CASE 3 PASSED]");
            System.out.println("  Base Dir:       " + baseDir);
            System.out.println("  Dangerous Path: " + dangerousPath);
            System.out.println("  Caught Exception: " + exception.getClass().getSimpleName() + " - " + exception.getMessage());
        }

        @Test
        @DisplayName("Test Case 4 (PII Masking): Ẩn 4 số giữa SĐT và viết tắt họ tên")
        void testCase4_PiiMasking_HidesPhoneAndMasksName() {
            String rawCustomer = "Nguyen Van An (0912345678)";
            String maskedCustomer = LogIncidentDTO.maskCustomer(rawCustomer);

            assertEquals("N*** A*** (091****678)", maskedCustomer);
            System.out.println("[TEST CASE 4 PASSED]");
            System.out.println("  Raw Customer:    " + rawCustomer);
            System.out.println("  Masked Customer: " + maskedCustomer);
        }
    }

    @Nested
    @DisplayName("Các Test Case Bổ Sung Mở Rộng")
    class ExtendedTestCases {

        @Test
        @DisplayName("SQL đã có LIMIT 50 (<= 100) -> Giữ nguyên LIMIT 50")
        void testSqlWithValidLimit() {
            String sql = "SELECT id, status FROM orders WHERE status = 'PENDING' LIMIT 50";
            String result = LogisticsSecurityValidator.validateSql(sql);
            assertEquals("SELECT id, status FROM orders WHERE status = 'PENDING' LIMIT 50", result);
        }

        @Test
        @DisplayName("SQL có LIMIT 5000 (> 100) -> Ép về LIMIT 100")
        void testSqlWithExcessiveLimit() {
            String sql = "SELECT * FROM deliveries LIMIT 5000";
            String result = LogisticsSecurityValidator.validateSql(sql);
            assertEquals("SELECT * FROM deliveries LIMIT 100", result);
        }

        @Test
        @DisplayName("SQL không phải SELECT -> Ném SecurityException")
        void testNonSelectQuery() {
            assertThrows(SecurityException.class, () -> LogisticsSecurityValidator.validateSql("UPDATE deliveries SET status = 'DONE'"));
            assertThrows(SecurityException.class, () -> LogisticsSecurityValidator.validateSql("DELETE FROM logs"));
            assertThrows(SecurityException.class, () -> LogisticsSecurityValidator.validateSql("INSERT INTO users VALUES (1, 'admin')"));
        }

        @Test
        @DisplayName("SQL chứa ký tự comment '--' -> Ném SecurityException")
        void testSqlCommentInjection() {
            assertThrows(SecurityException.class, () -> LogisticsSecurityValidator.validateSql("SELECT * FROM users WHERE name = 'admin' --"));
        }

        @Test
        @DisplayName("Đường dẫn hợp lệ trong baseDir -> Chấp thuận và chuẩn hóa")
        void testValidPath() {
            String baseDir = "C:/app/storage/reports";
            String fileName = "monthly_summary.pdf";
            Path sanitized = LogisticsSecurityValidator.sanitizeReportPath(baseDir, fileName);
            assertTrue(sanitized.toString().replace('\\', '/').endsWith("storage/reports/monthly_summary.pdf"));
        }

        @Test
        @DisplayName("Kiểm tra định dạng mã vận đơn chuẩn RK-\\d{4}-\\d{3}")
        void testTrackingCodeValidation() {
            assertTrue(LogIncidentDTO.validateTrackingCode("RK-2026-001"));
            assertTrue(LogIncidentDTO.validateTrackingCode("RK-2026-089"));
            assertFalse(LogIncidentDTO.validateTrackingCode("INVALID-123"));
            assertFalse(LogIncidentDTO.validateTrackingCode("RK-26-01"));

            // Khởi tạo DTO với mã vận đơn sai định dạng sẽ ném IllegalArgumentException
            assertThrows(IllegalArgumentException.class, () -> new LogIncidentDTO(
                    "2026-08-21 08:30:15", "test-service", "HN-01", "INVALID_TRACKING", "N*** A***", "Error"
            ));
        }

        @Test
        @DisplayName("Bóc tách toàn diện 2 dòng log thực tế từ đề bài")
        void testParseRealWorldLogs() {
            String log1 = "[2026-08-21 08:30:15] ERROR [sorting-hub-hn] - Delivery delayed! Tracking: RK-2026-001, Hub: HN-01, Reason: Vehicle breakdown, Customer: Nguyen Van An (Phone: 0912345678)";
            LogIncidentDTO dto1 = LogIncidentDTO.parseLog(log1);

            assertEquals("2026-08-21 08:30:15", dto1.timestamp());
            assertEquals("sorting-hub-hn", dto1.serviceName());
            assertEquals("HN-01", dto1.hubCode());
            assertEquals("RK-2026-001", dto1.trackingCode());
            assertEquals("N*** A*** (091****678)", dto1.maskedCustomer());
            assertEquals("Delivery delayed!", dto1.errorMessage());

            String log2 = "[2026-08-21 08:31:02] ERROR [payment-service] - COD settlement failed! Tracking: RK-2026-089, Hub: SG-02, Amount: 2500000, Customer: Tran Thi Binh (Phone: 0987654321)";
            LogIncidentDTO dto2 = LogIncidentDTO.parseLog(log2);

            assertEquals("2026-08-21 08:31:02", dto2.timestamp());
            assertEquals("payment-service", dto2.serviceName());
            assertEquals("SG-02", dto2.hubCode());
            assertEquals("RK-2026-089", dto2.trackingCode());
            assertEquals("T*** B*** (098****321)", dto2.maskedCustomer());
            assertEquals("COD settlement failed!", dto2.errorMessage());

            System.out.println("[PARSED LOG 1]: " + dto1);
            System.out.println("[PARSED LOG 2]: " + dto2);
        }
    }
}

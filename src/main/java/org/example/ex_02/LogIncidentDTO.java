package org.example.ex_02;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

public record LogIncidentDTO(
        String timestamp,
        String serviceName,
        String hubCode,
        String trackingCode,
        String maskedCustomer,
        String errorMessage
) {
    // Regex kiểm tra định dạng mã vận đơn chuẩn RK-\d{4}-\d{3}
    public static final String TRACKING_CODE_REGEX = "^RK-\\d{4}-\\d{3}$";
    private static final Pattern TRACKING_CODE_PATTERN = Pattern.compile(TRACKING_CODE_REGEX);

    // Regex bóc tách số điện thoại 10 số
    private static final Pattern PHONE_PATTERN = Pattern.compile("(0\\d{2})(\\d{4})(\\d{3})");

    // Regex bóc tách họ tên và số điện thoại từ chuỗi khách hàng dạng "Họ Tên (SĐT)" hoặc "Họ Tên (Phone: SĐT)"
    private static final Pattern CUSTOMER_INFO_PATTERN = Pattern.compile(
            "^(.*?)(?:\\s*\\((?:Phone:\\s*)?(\\d{10})\\))?$",
            Pattern.CASE_INSENSITIVE
    );

    // Regex bóc tách dòng log thô thực tế của hệ thống
    private static final Pattern LOG_LINE_PATTERN = Pattern.compile(
            "^\\[(.*?)\\]\\s+(\\w+)\\s+\\[(.*?)\\]\\s+-\\s+(.*?)(?:,\\s*Customer:\\s*(.*?))?$",
            Pattern.CASE_INSENSITIVE
    );

    public LogIncidentDTO {
        if (trackingCode != null && !validateTrackingCode(trackingCode)) {
            throw new IllegalArgumentException(
                    "Invalid tracking code format: '" + trackingCode + "'. Expected format is 'RK-YYYY-XXX' (e.g. RK-2026-001)"
            );
        }
    }

    public static boolean validateTrackingCode(String code) {
        return code != null && TRACKING_CODE_PATTERN.matcher(code.trim()).matches();
    }

    public static String maskPhoneNumber(String rawPhone) {
        if (rawPhone == null || rawPhone.isBlank()) {
            return "";
        }
        Matcher matcher = PHONE_PATTERN.matcher(rawPhone.trim());
        if (matcher.find()) {
            return matcher.group(1) + "****" + matcher.group(3);
        }
        // Trường hợp số điện thoại không chuẩn 10 số nhưng có độ dài >= 7
        String digits = rawPhone.trim();
        if (digits.length() == 10) {
            return digits.substring(0, 3) + "****" + digits.substring(7);
        }
        return digits;
    }

    public static String maskCustomerName(String rawName) {
        if (rawName == null || rawName.isBlank()) {
            return "";
        }
        String[] words = rawName.trim().split("\\s+");
        if (words.length == 1) {
            return words[0].substring(0, 1).toUpperCase() + "***";
        }
        // Lấy chữ cái đầu của từ đầu tiên (Họ) và từ cuối cùng (Tên)
        String first = words[0].substring(0, 1).toUpperCase() + "***";
        String last = words[words.length - 1].substring(0, 1).toUpperCase() + "***";
        return first + " " + last;
    }

    public static String maskCustomer(String rawCustomerInput) {
        if (rawCustomerInput == null || rawCustomerInput.isBlank()) {
            return "";
        }

        Matcher matcher = CUSTOMER_INFO_PATTERN.matcher(rawCustomerInput.trim());
        if (matcher.find()) {
            String namePart = matcher.group(1);
            String phonePart = matcher.group(2);

            String maskedName = maskCustomerName(namePart);
            if (phonePart != null && !phonePart.isBlank()) {
                String maskedPhone = maskPhoneNumber(phonePart);
                return maskedName + " (" + maskedPhone + ")";
            }
            return maskedName;
        }

        return maskCustomerName(rawCustomerInput);
    }

    public static String maskCustomer(String rawName, String rawPhone) {
        String maskedName = maskCustomerName(rawName);
        if (rawPhone != null && !rawPhone.isBlank()) {
            String maskedPhone = maskPhoneNumber(rawPhone);
            return maskedName + " (" + maskedPhone + ")";
        }
        return maskedName;
    }

    public static LogIncidentDTO parseLog(String rawLog) {
        if (rawLog == null || rawLog.isBlank()) {
            throw new IllegalArgumentException("Raw log cannot be null or empty");
        }

        // 1. Trích xuất Timestamp
        Pattern tsPattern = Pattern.compile("\\[(\\d{4}-\\d{2}-\\d{2}\\s+\\d{2}:\\d{2}:\\d{2})\\]");
        Matcher tsMatcher = tsPattern.matcher(rawLog);
        String timestamp = tsMatcher.find() ? tsMatcher.group(1) : "";

        // 2. Trích xuất Service Name
        Pattern servicePattern = Pattern.compile("\\[([a-zA-Z0-9_-]+)\\]\\s+-");
        Matcher serviceMatcher = servicePattern.matcher(rawLog);
        String serviceName = serviceMatcher.find() ? serviceMatcher.group(1) : "";

        // 3. Trích xuất Tracking Code
        Pattern trackingPattern = Pattern.compile("Tracking:\\s*([A-Za-z0-9-]+)");
        Matcher trackingMatcher = trackingPattern.matcher(rawLog);
        String trackingCode = trackingMatcher.find() ? trackingMatcher.group(1) : "";

        // 4. Trích xuất Hub Code
        Pattern hubPattern = Pattern.compile("Hub:\\s*([A-Za-z0-9-]+)");
        Matcher hubMatcher = hubPattern.matcher(rawLog);
        String hubCode = hubMatcher.find() ? hubMatcher.group(1) : "";

        // 5. Trích xuất Thông tin Customer
        Pattern customerPattern = Pattern.compile("Customer:\\s*(.*)$", Pattern.CASE_INSENSITIVE);
        Matcher customerMatcher = customerPattern.matcher(rawLog);
        String rawCustomer = customerMatcher.find() ? customerMatcher.group(1).trim() : "";
        String maskedCustomer = maskCustomer(rawCustomer);

        // 6. Trích xuất Error Message
        // Tìm phần sau dấu '-' cho tới trước các thông số metadata hoặc toàn bộ thông báo lỗi
        Pattern errorPattern = Pattern.compile("-\\s+([^,;!]+[!?:.]?)");
        Matcher errorMatcher = errorPattern.matcher(rawLog);
        String errorMessage = errorMatcher.find() ? errorMatcher.group(1).trim() : "";

        return new LogIncidentDTO(timestamp, serviceName, hubCode, trackingCode, maskedCustomer, errorMessage);
    }
}

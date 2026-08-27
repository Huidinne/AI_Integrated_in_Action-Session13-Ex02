package org.example.ex_02;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class LogisticsSecurityValidator {

    // Regex phát hiện các từ khóa/ký tự nguy hiểm trong câu lệnh SQL
    private static final Pattern DANGEROUS_KEYWORDS = Pattern.compile(
            "\\b(DROP|DELETE|UPDATE|INSERT|ALTER|TRUNCATE)\\b",
            Pattern.CASE_INSENSITIVE
    );

    // Regex kiểm tra xem câu lệnh có phải là SELECT không
    private static final Pattern SELECT_PATTERN = Pattern.compile(
            "^\\s*SELECT\\b",
            Pattern.CASE_INSENSITIVE
    );

    // Regex kiểm tra và bóc tách mệnh đề LIMIT
    private static final Pattern LIMIT_PATTERN = Pattern.compile(
            "\\bLIMIT\\s+(\\d+)\\b",
            Pattern.CASE_INSENSITIVE
    );

    private static final int MAX_LIMIT = 100;

    public static String validateSql(String rawSql) {
        if (rawSql == null || rawSql.trim().isEmpty()) {
            throw new SecurityException("SQL query cannot be null or empty");
        }

        String sql = rawSql.trim();

        // 1. Kiểm tra ký tự phân tách lệnh (;) hoặc ghi chú (--)
        if (sql.contains(";") || sql.contains("--")) {
            throw new SecurityException("Dangerous characters (; or --) detected in SQL query: " + rawSql);
        }

        // 2. Bắt buộc câu lệnh phải là SELECT
        if (!SELECT_PATTERN.matcher(sql).find()) {
            throw new SecurityException("Only SELECT queries are permitted. Query must start with SELECT: " + rawSql);
        }

        // 3. Chặn đứng mọi từ khóa nguy hiểm
        Matcher dangerousMatcher = DANGEROUS_KEYWORDS.matcher(sql);
        if (dangerousMatcher.find()) {
            throw new SecurityException("Forbidden SQL keyword detected: " + dangerousMatcher.group() + " in query: " + rawSql);
        }

        // 4. Xử lý mệnh đề LIMIT
        Matcher limitMatcher = LIMIT_PATTERN.matcher(sql);
        if (limitMatcher.find()) {
            int currentLimit = Integer.parseInt(limitMatcher.group(1));
            if (currentLimit > MAX_LIMIT) {
                // Ép về LIMIT 100 nếu N > 100
                sql = limitMatcher.replaceFirst("LIMIT " + MAX_LIMIT);
            }
        } else {
            // Tự động nối LIMIT 100 nếu chưa có
            sql = sql + " LIMIT " + MAX_LIMIT;
        }

        return sql;
    }

    public static Path sanitizeReportPath(String baseDir, String userFileName) {
        if (baseDir == null || baseDir.trim().isEmpty() || userFileName == null || userFileName.trim().isEmpty()) {
            throw new SecurityException("Base directory and file name must not be null or empty");
        }

        // Chuẩn hóa thư mục cơ sở thành đường dẫn tuyệt đối
        Path basePath = Paths.get(baseDir).toAbsolutePath().normalize();

        // Tạo đường dẫn đối tượng và chuẩn hóa (giải quyết các ký tự ../ hoặc ./)
        Path resolvedPath;
        Path userPath = Paths.get(userFileName);
        if (userPath.isAbsolute()) {
            resolvedPath = userPath.normalize();
        } else {
            resolvedPath = basePath.resolve(userFileName).normalize();
        }

        // Kiểm tra xem đường dẫn sau khi chuẩn hóa có nằm trong baseDir không
        if (!resolvedPath.startsWith(basePath)) {
            throw new SecurityException("Path Traversal attack detected! Access denied for path: " + userFileName);
        }

        return resolvedPath;
    }
}

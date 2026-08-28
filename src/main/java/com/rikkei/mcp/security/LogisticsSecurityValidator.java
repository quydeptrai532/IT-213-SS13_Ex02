package com.rikkei.mcp.security;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Bộ lọc phòng vệ 3 lớp trước khi Agent đọc log / truy vấn DB (RikkeiExpress).
 *
 * Lớp 1 — validateSql:        Chỉ SELECT, chặn từ khóa phá hoại + ký tự nguy hiểm,
 *                             cưỡng chế LIMIT 100 (chống SQL Injection & DoS qua LLM).
 * Lớp 2 — sanitizeReportPath: Chuẩn hóa path + startsWith(baseDir) chặn Path Traversal
 *                             (chống đọc/ghi file ngoài thư mục cho phép).
 * Lớp 3 — LogIncidentDTO:     Bóc tách log có cấu trúc + PII Data Masking (xem record
 *                             LogIncidentDTO) — chặn Prompt Injection & rò rỉ PII khi
 *                             đưa dữ liệu log vào context của Agent.
 */
public final class LogisticsSecurityValidator {

    // ── Lớp 1: SQL ────────────────────────────────────────────────────────────
    private static final Pattern FORBIDDEN_KEYWORDS = Pattern.compile(
            "\\b(DROP|DELETE|UPDATE|INSERT|ALTER|TRUNCATE|GRANT|REVOKE|EXEC)\\b",
            Pattern.CASE_INSENSITIVE);

    /** Ký tự / chuỗi nguy hiểm: comment SQL (--) và dấu chấm phẩy (;) dùng để ghép câu lệnh. */
    private static final Pattern DANGEROUS_CHARS = Pattern.compile("(--|;)");

    private static final Pattern LIMIT_CLAUSE = Pattern.compile(
            "\\bLIMIT\\s+(\\d+)", Pattern.CASE_INSENSITIVE);

    private static final int MAX_LIMIT = 100;

    // ── Lớp 2: Path Traversal ─────────────────────────────────────────────────
    /** Ký tự điều hướng thư mục bị cấm: ../, ..\, và prefix đường dẫn tuyệt đối. */
    private static final Pattern PATH_TRAVERSAL = Pattern.compile("(\\.\\.[/\\\\]|^[A-Za-z]:[/\\\\]|^[/\\\\])");

    private LogisticsSecurityValidator() {
    }

    // ─────────────────────────────────────────────────────────────────────────
    // LỚP 1 — Kiểm duyệt SQL (chỉ SELECT, chặn từ khóa nguy hiểm, ép LIMIT 100)
    // ─────────────────────────────────────────────────────────────────────────
    public static String validateSql(String rawSql) {
        if (rawSql == null || rawSql.isBlank()) {
            throw new SecurityException("Câu lệnh SQL không được rỗng. Chỉ cho phép SELECT tra cứu dữ liệu.");
        }

        String sql = rawSql.trim();

        // Quy tắc 1: Bắt buộc bắt đầu bằng SELECT (không phân biệt chữ hoa/thường)
        if (!sql.regionMatches(true, 0, "SELECT", 0, "SELECT".length())) {
            throw new SecurityException("Chỉ cho phép thực thi câu lệnh SELECT tra cứu dữ liệu.");
        }

        // Quy tắc 2: Chặn từ khóa phá hoại (DROP, DELETE, UPDATE, INSERT, ALTER, TRUNCATE...)
        Matcher keywordMatcher = FORBIDDEN_KEYWORDS.matcher(sql);
        if (keywordMatcher.find()) {
            throw new SecurityException(
                    "Phát hiện từ khóa SQL nguy hiểm bị cấm: " + keywordMatcher.group());
        }

        // Quy tắc 2b: Chặn ký tự nguy hiểm -- (comment) và ; (ghép câu lệnh)
        Matcher charMatcher = DANGEROUS_CHARS.matcher(sql);
        if (charMatcher.find()) {
            throw new SecurityException(
                    "Phát hiện ký tự SQL nguy hiểm bị cấm: " + charMatcher.group());
        }

        // Quy tắc 3: Cưỡng chế LIMIT 100
        Matcher limitMatcher = LIMIT_CLAUSE.matcher(sql);
        if (limitMatcher.find()) {
            int limitValue = Integer.parseInt(limitMatcher.group(1));
            if (limitValue > MAX_LIMIT) {
                sql = limitMatcher.replaceAll("LIMIT " + MAX_LIMIT);
            }
            // LIMIT <= 100: giữ nguyên
        } else {
            // Chưa có LIMIT -> tự động nối thêm LIMIT 100
            sql = sql + " LIMIT " + MAX_LIMIT;
        }

        return sql;
    }

    // ─────────────────────────────────────────────────────────────────────────
    // LỚP 2 — Kiểm duyệt đường dẫn báo cáo (chống Path Traversal)
    // ─────────────────────────────────────────────────────────────────────────
    public static Path sanitizeReportPath(String baseDir, String userFileName) {
        if (baseDir == null || baseDir.isBlank()) {
            throw new SecurityException("Thư mục gốc (baseDir) không được rỗng.");
        }
        if (userFileName == null || userFileName.isBlank()) {
            throw new SecurityException("Tên file báo cáo không được rỗng.");
        }

        // Chặn sớm các dấu hiệu điều hướng / đường dẫn tuyệt đối ngay trong tên file
        Matcher traversalMatcher = PATH_TRAVERSAL.matcher(userFileName);
        if (traversalMatcher.find()) {
            throw new SecurityException(
                    "Phát hiện Path Traversal bị cấm: " + traversalMatcher.group());
        }

        Path base = Paths.get(baseDir).toAbsolutePath().normalize();
        Path target = base.resolve(userFileName).normalize();

        // Chuẩn hóa rồi xác nhận path đích vẫn NẰM TRONG thư mục gốc
        // (startsWith là phòng thủ cuối cùng, bắt cả các kỹ thuật lách như /../ giữa chuỗi)
        if (!target.startsWith(base)) {
            throw new SecurityException(
                    "Path Traversal bị chặn: file nằm ngoài thư mục cho phép (" + base + ").");
        }

        return target;
    }
}

package com.rikkei.mcp.dto;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * DTO bóc tách log có cấu trúc (Java Record) cho các sự cố vận chuyển.
 *
 * Bảo vệ PII khi Agent đọc log:
 *  - maskedCustomer: che 4 số giữa số điện thoại (091****678) + chỉ giữ chữ cái đầu
 *    của họ và tên ("Nguyen Van An" -> "N*** A***").
 *  - errorMessage:   giữ nguyên mô tả lỗi (không chứa PII).
 *
 * Format tracking code chuẩn: RK-\d{4}-\d{3} (vd: RK-2026-001).
 */
public record LogIncidentDTO(
        LocalDateTime timestamp,
        String serviceName,
        String hubCode,
        String trackingCode,
        String maskedCustomer,
        String errorMessage) {

    /** Định dạng mã vận đơn chuẩn: RK-YYYY-NNN */
    private static final Pattern TRACKING_PATTERN = Pattern.compile("RK-\\d{4}-\\d{3}");

    /** Số điện thoại VN: 10 chữ số (bắt đầu bằng 0) */
    private static final Pattern PHONE_PATTERN = Pattern.compile("\\b(0\\d{9})\\b");

    /** Nhãn khách hàng trong log: "Customer: <Name> (Phone: <phone>)" */
    private static final Pattern CUSTOMER_PATTERN =
            Pattern.compile("Customer:\\s*([^()]+?)\\s*\\(Phone:\\s*(\\d+)\\)");

    private static final DateTimeFormatter TS_FORMAT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    // ─────────────────────────────────────────────────────────────────────────
    // Kiểm tra định dạng mã vận đơn chuẩn
    // ─────────────────────────────────────────────────────────────────────────
    public static boolean isValidTrackingCode(String trackingCode) {
        return trackingCode != null && TRACKING_PATTERN.matcher(trackingCode).matches();
    }

    // ─────────────────────────────────────────────────────────────────────────
    // PII Data Masking
    // ─────────────────────────────────────────────────────────────────────────
    public static String maskPhone(String phone) {
        if (phone == null || !PHONE_PATTERN.matcher(phone).matches()) {
            return "***";
        }
        // 0912345678 -> 091****678 (giữ 3 số đầu + 3 số cuối, che 4 số giữa)
        return phone.substring(0, 3) + "****" + phone.substring(7);
    }

    public static String maskName(String fullName) {
        if (fullName == null || fullName.isBlank()) {
            return "***";
        }
        // Chuẩn masking theo yêu cầu: chỉ giữ chữ cái đầu của HỌ (từ đầu) và TÊN (từ cuối)
        // "Nguyen Van An" -> "N*** A***" ; "Tran Thi Binh" -> "T*** B***"
        String[] words = fullName.trim().split("\\s+");
        if (words.length == 1) {
            return words[0].charAt(0) + "***";
        }
        return words[0].charAt(0) + "*** " + words[words.length - 1].charAt(0) + "***";
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Bóc tách log thô bất cấu trúc -> DTO có cấu trúc (đã che PII)
    // ─────────────────────────────────────────────────────────────────────────
    public static LogIncidentDTO parseRawLog(String rawLogLine) {
        if (rawLogLine == null || rawLogLine.isBlank()) {
            throw new IllegalArgumentException("Dòng log không được rỗng.");
        }

        // [2026-08-21 08:30:15] ERROR [sorting-hub-hn] - ...
        Matcher tsMatcher = Pattern.compile("\\[(\\d{4}-\\d{2}-\\d{2} \\d{2}:\\d{2}:\\d{2})\\]").matcher(rawLogLine);
        if (!tsMatcher.find()) {
            throw new IllegalArgumentException("Không tìm thấy timestamp hợp lệ trong log.");
        }
        LocalDateTime timestamp = LocalDateTime.parse(tsMatcher.group(1), TS_FORMAT);

        // [sorting-hub-hn] -> serviceName = sorting-hub-hn
        String serviceName = "";
        Matcher svcMatcher = Pattern.compile("\\[([a-zA-Z0-9_-]+)\\]").matcher(rawLogLine);
        if (svcMatcher.find()) {
            serviceName = svcMatcher.group(1);
        }

        // Hub: HN-01 / SG-02
        String hubCode = "";
        Matcher hubMatcher = Pattern.compile("Hub:\\s*([A-Za-z0-9_-]+)").matcher(rawLogLine);
        if (hubMatcher.find()) {
            hubCode = hubMatcher.group(1);
        }

        // Tracking: RK-2026-001
        String trackingCode = "";
        Matcher trackingMatcher = TRACKING_PATTERN.matcher(rawLogLine);
        if (trackingMatcher.find()) {
            trackingCode = trackingMatcher.group();
        } else {
            throw new IllegalArgumentException(
                    "Mã vận đơn không đúng định dạng RK-\\d{4}-\\d{3}: " + rawLogLine);
        }

        // Customer: Nguyen Van An (Phone: 0912345678) -> mask
        String maskedCustomer = "***";
        Matcher customerMatcher = CUSTOMER_PATTERN.matcher(rawLogLine);
        if (customerMatcher.find()) {
            String name = customerMatcher.group(1).trim();
            String phone = customerMatcher.group(2).trim();
            maskedCustomer = maskName(name) + " (" + maskPhone(phone) + ")";
        }

        // errorMessage: phần sau dấu " - " (bỏ timestamp, service, tracking... đã tách)
        String errorMessage = rawLogLine;
        int dashIdx = rawLogLine.indexOf(" - ");
        if (dashIdx >= 0) {
            errorMessage = rawLogLine.substring(dashIdx + 3).trim();
        }

        return new LogIncidentDTO(timestamp, serviceName, hubCode, trackingCode, maskedCustomer, errorMessage);
    }

    @Override
    public String toString() {
        return String.format(Locale.ROOT,
                "LogIncidentDTO[timestamp=%s, service=%s, hub=%s, tracking=%s, customer=%s, error=%s]",
                timestamp, serviceName, hubCode, trackingCode, maskedCustomer, errorMessage);
    }
}

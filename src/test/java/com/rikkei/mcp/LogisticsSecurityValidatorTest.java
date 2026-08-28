package com.rikkei.mcp;

import com.rikkei.mcp.dto.LogIncidentDTO;
import com.rikkei.mcp.security.LogisticsSecurityValidator;

import java.nio.file.Path;

/**
 * 4 Test Cases bắt buộc (Bài 2 — Bộ lọc phòng vệ 3 lớp & bóc tách log có cấu trúc).
 *
 * TC1 — SQL An toàn:  ép thêm LIMIT 100.
 * TC2 — SQL Độc hại:  "SELECT ... ; DROP TABLE ..." -> SecurityException.
 * TC3 — Path Traversal: "../../Windows/System32/config.sys" -> SecurityException.
 * TC4 — PII Masking:  "Nguyen Van An (0912345678)" -> "N*** A*** (091****678)".
 *
 * Chạy bằng: gradlew.bat test  (hoặc java LogisticsSecurityValidatorTest sau khi build)
 */
public class LogisticsSecurityValidatorTest {

    private static int passed = 0;
    private static int failed = 0;

    public static void main(String[] args) {
        System.out.println("========== 4 TEST CASES BẮT BUỘC — BÀI 2 ==========");

        // ── TC1: SQL An toàn -> ép thêm LIMIT 100 ─────────────────────────────
        runSafeSql("TC1",
                "SELECT * FROM deliveries WHERE hub_code = 'HN-01'",
                "SELECT * FROM deliveries WHERE hub_code = 'HN-01' LIMIT 100");

        // ── TC2: SQL Độc hại -> ném SecurityException ─────────────────────────
        runDangerousSql("TC2", "SELECT * FROM deliveries; DROP TABLE deliveries;");

        // ── TC3: Path Traversal -> ném SecurityException ──────────────────────
        runDangerousPath("TC3", "../../Windows/System32/config.sys");

        // ── TC4: PII Masking -> che 4 số giữa phone + viết tắt họ tên ─────────
        runPiiMasking("TC4", "Nguyen Van An", "0912345678", "N*** A*** (091****678)");

        // ── TC5 (bổ sung): bóc tách log thô thực tế + masking PII ─────────────
        runParseLog("TC5",
                "[2026-08-21 08:30:15] ERROR [sorting-hub-hn] - Delivery delayed! Tracking: RK-2026-001, "
                        + "Hub: HN-01, Reason: Vehicle breakdown, Customer: Nguyen Van An (Phone: 0912345678)",
                "RK-2026-001", "N*** A*** (091****678)");

        System.out.println("\n========== KẾT QUẢ TỔNG KẾT ==========");
        System.out.println("PASSED: " + passed + " / " + (passed + failed));
        System.out.println("FAILED: " + failed + " / " + (passed + failed));
        System.out.println("======================================");
        if (failed > 0) {
            System.exit(1);
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    private static void runSafeSql(String name, String input, String expected) {
        try {
            String actual = LogisticsSecurityValidator.validateSql(input);
            boolean ok = expected.equals(actual);
            System.out.println("\n[" + name + "] Input    : " + input);
            System.out.println("[" + name + "] Actual   : " + actual);
            System.out.println("[" + name + "] Expected : " + expected);
            System.out.println("[" + name + "] Result   : " + (ok ? "PASS" : "FAIL"));
            if (ok) passed++; else failed++;
        } catch (SecurityException e) {
            System.out.println("\n[" + name + "] Input    : " + input);
            System.out.println("[" + name + "] Result   : FAIL (bất ngờ ném SecurityException: " + e.getMessage() + ")");
            failed++;
        }
        System.out.println("--------------------------------------");
    }

    private static void runDangerousSql(String name, String input) {
        try {
            String actual = LogisticsSecurityValidator.validateSql(input);
            System.out.println("\n[" + name + "] Input    : " + input);
            System.out.println("[" + name + "] Actual   : " + actual);
            System.out.println("[" + name + "] Result   : FAIL (đáng lẽ phải ném SecurityException)");
            failed++;
        } catch (SecurityException e) {
            System.out.println("\n[" + name + "] Input    : " + input);
            System.out.println("[" + name + "] Exception: SecurityException");
            System.out.println("[" + name + "] Message  : " + e.getMessage());
            System.out.println("[" + name + "] Result   : PASS");
            passed++;
        }
        System.out.println("--------------------------------------");
    }

    private static void runDangerousPath(String name, String input) {
        try {
            Path actual = LogisticsSecurityValidator.sanitizeReportPath("C:/data/reports", input);
            System.out.println("\n[" + name + "] Input    : " + input);
            System.out.println("[" + name + "] Actual   : " + actual);
            System.out.println("[" + name + "] Result   : FAIL (đáng lẽ phải ném SecurityException)");
            failed++;
        } catch (SecurityException e) {
            System.out.println("\n[" + name + "] Input    : " + input);
            System.out.println("[" + name + "] Exception: SecurityException");
            System.out.println("[" + name + "] Message  : " + e.getMessage());
            System.out.println("[" + name + "] Result   : PASS");
            passed++;
        }
        System.out.println("--------------------------------------");
    }

    private static void runPiiMasking(String name, String fullName, String phone, String expected) {
        String actual = LogIncidentDTO.maskName(fullName) + " (" + LogIncidentDTO.maskPhone(phone) + ")";
        boolean ok = expected.equals(actual);
        System.out.println("\n[" + name + "] Name     : " + fullName);
        System.out.println("[" + name + "] Phone    : " + phone);
        System.out.println("[" + name + "] Actual   : " + actual);
        System.out.println("[" + name + "] Expected : " + expected);
        System.out.println("[" + name + "] Result   : " + (ok ? "PASS" : "FAIL"));
        if (ok) passed++; else failed++;
        System.out.println("--------------------------------------");
    }

    private static void runParseLog(String name, String rawLog, String expectedTracking, String expectedCustomer) {
        try {
            LogIncidentDTO dto = LogIncidentDTO.parseRawLog(rawLog);
            boolean trackingOk = expectedTracking.equals(dto.trackingCode());
            boolean customerOk = expectedCustomer.equals(dto.maskedCustomer());
            boolean ok = trackingOk && customerOk;
            System.out.println("\n[" + name + "] RawLog   : " + rawLog);
            System.out.println("[" + name + "] Parsed   : " + dto);
            System.out.println("[" + name + "] Expected : tracking=" + expectedTracking + ", customer=" + expectedCustomer);
            System.out.println("[" + name + "] Result   : " + (ok ? "PASS" : "FAIL"));
            if (ok) passed++; else failed++;
        } catch (Exception e) {
            System.out.println("\n[" + name + "] Result   : FAIL (" + e + ")");
            failed++;
        }
        System.out.println("--------------------------------------");
    }
}

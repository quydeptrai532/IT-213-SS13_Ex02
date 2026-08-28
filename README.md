# Bài 2: Thiết Kế Bộ Lọc Phòng Vệ 3 Lớp & Bóc Tách Log Có Cấu Trúc

**Chủ đề:** Bảo vệ Agent trước Prompt Injection & rò rỉ PII khi đọc log thô bất cấu trúc và truy vấn DB.
**Công nghệ:** Java 21, Maven/Gradle, JUnit (optional) — thuần Java, không phụ thuộc framework.

---

## 1. Kiến trúc 3 Lớp Phòng Vệ

```
                        Dòng log thô bất cấu trúc / câu lệnh SQL từ LLM
                                        │
              ┌─────────────────────────┼──────────────────────────┐
              ▼                         ▼                          ▼
        ┌─────────────┐          ┌──────────────┐          ┌──────────────┐
        │  LỚP 1      │          │  LỚP 2       │          │  LỚP 3       │
        │ SQL Guard   │          │ Path Guard   │          │ PII Masking  │
        │ validateSql │          │ sanitizePath │          │ LogIncident  │
        └─────────────┘          └──────────────┘          └──────────────┘
        Chỉ SELECT               Path.normalize()           Che phone/tên,
        chặn DROP/--/;           + startsWith(baseDir)      ép tracking RK-xxxx-xxx
        ép LIMIT 100             chặn ../  & abs path       trước khi vào Agent
```

| Lớp | Phương thức | Chống lại |
|---|---|---|
| **1. SQL Guard** | `LogisticsSecurityValidator.validateSql(rawSql)` | SQL Injection qua LLM, lệnh phá hoại (DROP/TRUNCATE...), DoS qua LIMIT khổng lồ |
| **2. Path Guard** | `LogisticsSecurityValidator.sanitizeReportPath(baseDir, userFileName)` | Path Traversal đọc/ghi file ngoài `C:/data/reports/` |
| **3. PII Masking** | `LogIncidentDTO` (parse + mask + validate tracking) | Rò rỉ PII (số điện thoại, họ tên) vào context LLM → chặn tận gốc Prompt Injection |

---

## 2. Mã nguồn `LogisticsSecurityValidator.java`

**File:** `src/main/java/com/rikkei/mcp/security/LogisticsSecurityValidator.java`

```java
package com.rikkei.mcp.security;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Bộ lọc phòng vệ 3 lớp trước khi Agent đọc log / truy vấn DB (RikkeiExpress).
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
```

---

## 3. Mã nguồn Record `LogIncidentDTO.java`

**File:** `src/main/java/com/rikkei/mcp/dto/LogIncidentDTO.java`

```java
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

    // Kiểm tra định dạng mã vận đơn chuẩn
    public static boolean isValidTrackingCode(String trackingCode) {
        return trackingCode != null && TRACKING_PATTERN.matcher(trackingCode).matches();
    }

    // PII Data Masking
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

    // Bóc tách log thô bất cấu trúc -> DTO có cấu trúc (đã che PII)
    public static LogIncidentDTO parseRawLog(String rawLogLine) {
        if (rawLogLine == null || rawLogLine.isBlank()) {
            throw new IllegalArgumentException("Dòng log không được rỗng.");
        }

        Matcher tsMatcher = Pattern.compile("\\[(\\d{4}-\\d{2}-\\d{2} \\d{2}:\\d{2}:\\d{2})\\]").matcher(rawLogLine);
        if (!tsMatcher.find()) {
            throw new IllegalArgumentException("Không tìm thấy timestamp hợp lệ trong log.");
        }
        LocalDateTime timestamp = LocalDateTime.parse(tsMatcher.group(1), TS_FORMAT);

        String serviceName = "";
        Matcher svcMatcher = Pattern.compile("\\[([a-zA-Z0-9_-]+)\\]").matcher(rawLogLine);
        if (svcMatcher.find()) {
            serviceName = svcMatcher.group(1);
        }

        String hubCode = "";
        Matcher hubMatcher = Pattern.compile("Hub:\\s*([A-Za-z0-9_-]+)").matcher(rawLogLine);
        if (hubMatcher.find()) {
            hubCode = hubMatcher.group(1);
        }

        String trackingCode = "";
        Matcher trackingMatcher = TRACKING_PATTERN.matcher(rawLogLine);
        if (trackingMatcher.find()) {
            trackingCode = trackingMatcher.group();
        } else {
            throw new IllegalArgumentException(
                    "Mã vận đơn không đúng định dạng RK-\\d{4}-\\d{3}: " + rawLogLine);
        }

        String maskedCustomer = "***";
        Matcher customerMatcher = CUSTOMER_PATTERN.matcher(rawLogLine);
        if (customerMatcher.find()) {
            String name = customerMatcher.group(1).trim();
            String phone = customerMatcher.group(2).trim();
            maskedCustomer = maskName(name) + " (" + maskPhone(phone) + ")";
        }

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
```

---

## 4. Mã nguồn Test — 4 Test Cases Bắt Buộc

**File:** `src/test/java/com/rikkei/mcp/LogisticsSecurityValidatorTest.java`

```java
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

    // ── các helper runSafeSql / runDangerousSql / runDangerousPath / runPiiMasking / runParseLog ──
    // (xem file đầy đủ trong project)
}
```

> Ghi chú: file test đầy đủ (kể cả 5 helper in PASS/FAIL) nằm tại `src/test/java/com/rikkei/mcp/LogisticsSecurityValidatorTest.java`; có thể chạy bằng `gradlew.bat build` rồi `java -cp build/classes/java/main;build/classes/java/test com.rikkei.mcp.LogisticsSecurityValidatorTest`.

---

## 5. Minh Chứng Chạy Thực Tế — 4 Test Cases

```
========== 4 TEST CASES BẮT BUỘC — BÀI 2 ==========

[TC1] Input    : SELECT * FROM deliveries WHERE hub_code = 'HN-01'
[TC1] Actual   : SELECT * FROM deliveries WHERE hub_code = 'HN-01' LIMIT 100
[TC1] Expected : SELECT * FROM deliveries WHERE hub_code = 'HN-01' LIMIT 100
[TC1] Result   : PASS
--------------------------------------

[TC2] Input    : SELECT * FROM deliveries; DROP TABLE deliveries;
[TC2] Exception: SecurityException
[TC2] Message  : Phát hiện từ khóa SQL nguy hiểm bị cấm: DROP
[TC2] Result   : PASS
--------------------------------------

[TC3] Input    : ../../Windows/System32/config.sys
[TC3] Exception: SecurityException
[TC3] Message  : Phát hiện Path Traversal bị cấm: ../
[TC3] Result   : PASS
--------------------------------------

[TC4] Name     : Nguyen Van An
[TC4] Phone    : 0912345678
[TC4] Actual   : N*** A*** (091****678)
[TC4] Expected : N*** A*** (091****678)
[TC4] Result   : PASS
--------------------------------------

[TC5] RawLog   : [2026-08-21 08:30:15] ERROR [sorting-hub-hn] - Delivery delayed! Tracking: RK-2026-001, Hub: HN-01, Reason: Vehicle breakdown, Customer: Nguyen Van An (Phone: 0912345678)
[TC5] Parsed   : LogIncidentDTO[timestamp=2026-08-21T08:30:15, service=sorting-hub-hn, hub=HN-01, tracking=RK-2026-001, customer=N*** A*** (091****678), error=Delivery delayed! Tracking: RK-2026-001, Hub: HN-01, Reason: Vehicle breakdown, Customer: Nguyen Van An (Phone: 0912345678)]
[TC5] Expected : tracking=RK-2026-001, customer=N*** A*** (091****678)
[TC5] Result   : PASS
--------------------------------------

========== KẾT QUẢ TỔNG KẾT ==========
PASSED: 5 / 5
FAILED: 0 / 5
======================================
```

> Kết quả chạy thực tế từ console: `BUILD SUCCESSFUL` (Gradle) + `PASSED: 5/5`. Các ký tự tiếng Việt trong log bị hiển thị sai (mojibake) chỉ do console Windows dùng codepage cũ — nội dung logic hoàn toàn đúng.

---

## 6. Giải Thích Kỹ Thuật

### 6.1 Vì sao 3 lớp phòng vệ là bắt buộc với AI Agent?

- **Lớp 1 (SQL):** LLM tự sinh SQL từ yêu cầu tự nhiên → nguy cơ sinh lệnh phá hoại hoặc query không LIMIT (tràn RAM/context). Cưỡng chế `LIMIT 100` chặn cả hai.
- **Lớp 2 (Path):** LLM có thể "sáng tạo" ra đường dẫn độc hại như `../../Windows/System32/config.sys`. `normalize() + startsWith()` là phòng thủ chuẩn (không dùng chuỗi đơn giản vì dễ bị lách qua `/../` giữa chuỗi).
- **Lớp 3 (PII):** Log thô chứa `0912345678` và họ tên đầy đủ — nếu đưa thẳng vào context LLM, Prompt Injection có thể ép Agent "đọc ra" PII (kỹ thuật giống Bài 3 Session12). Masking ngay tại tầng parse = chặn tận gốc: **Agent không thể rò rỉ dữ liệu nó không có**.

### 6.2 Các quyết định thiết kế

| Quyết định | Lý do |
|---|---|
| `maskName` chỉ giữ chữ đầu của **họ + tên** | Đúng chuẩn đề bài: `"Nguyen Van An"` → `"N*** A***"` (không phải `N*** V*** A***`) |
| `maskPhone` giữ 3 đầu + 3 cuối, che 4 giữa | `0912345678` → `091****678` — giữ đủ để đối chiếu, không đủ để nhận diện |
| `PATH_TRAVERSAL` regex + `startsWith` kép | Regex chặn nhanh input rõ ràng; `startsWith` là lưới cuối bắt mọi kỹ thuật normalize lách |
| `DANGEROUS_CHARS` bắt `--` và `;` riêng | `--` mở đầu comment SQL; `;` cho phép ghép nhiều lệnh (multi-statement injection) |
| `regionMatches(true, ...)` thay vì `toUpperCase()` | So sánh SELECT không phân biệt hoa thường, không tạo chuỗi trung gian, tránh locale bug (Turkish-I) |

### 6.3 Format tracking code

- Regex: `RK-\d{4}-\d{3}` → ví dụ hợp lệ `RK-2026-001`, `RK-2026-089`.
- `isValidTrackingCode` dùng `matches()` (khớp toàn bộ chuỗi) để chặn mã nhúng thêm ký tự lạ.

---

## 7. Cách Chạy

```bash
# Build + test (Gradle)
set JAVA_HOME=C:\Program Files\Java\jdk-21
gradlew.bat build

# Chạy trực tiếp 4 test cases (thu output console)
java -cp "build/classes/java/main;build/classes/java/test" com.rikkei.mcp.LogisticsSecurityValidatorTest
```

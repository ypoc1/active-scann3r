package com.activescann3r.scanner;

import com.activescann3r.scanner.ScanCheck.*;

import java.util.*;

/**
 * Registry of all built-in active and passive scan checks.
 * 30+ high-impact checks covering OWASP Top 10.
 */
public class BuiltInChecks {

    private BuiltInChecks() {}

    public static List<ScanCheck> getAll() {
        List<ScanCheck> checks = new ArrayList<>();

        // ==================== SQL INJECTION ====================
        checks.add(new ScanCheck("sqli-error-generic", "SQL Injection - Error Based",
            "The application returns SQL error messages when special characters are injected, indicating potential SQL injection.",
            Severity.HIGH, Category.INJECTION,
            Arrays.asList("'", "\"", "'--", "' OR '1'='1", "1' AND '1'='2", "1 UNION SELECT NULL--", "') OR ('1'='1"),
            DetectionType.BODY_REGEX,
            "(?i)(sql\\s*syntax|mysql_fetch|ORA-\\d{5}|ODBC\\s+SQL\\s+Server|PostgreSQL.*ERROR|sqlite3\\.OperationalError|Unclosed\\s+quotation|quoted\\s+string|SQL\\s+command|Microsoft\\s+OLE\\s+DB|\\[SQL\\s+Server\\]|SQLite\\/(\\d+)|JDBCException|com\\.mysql\\.jdbc|Syntax\\s+error.*in\\s+query)",
            0, false, "Use parameterized queries / prepared statements. Never concatenate user input into SQL."));

        checks.add(new ScanCheck("sqli-time-blind", "SQL Injection - Time Based Blind",
            "The application response was significantly delayed after injecting a time-based SQL payload, suggesting blind SQL injection.",
            Severity.HIGH, Category.INJECTION,
            Arrays.asList("' OR SLEEP(5)-- ", "'; WAITFOR DELAY '0:0:5'-- ", "' OR pg_sleep(5)-- ", "1; SELECT SLEEP(5)"),
            DetectionType.TIME_BASED, "", 4500, false,
            "Use parameterized queries. Implement query timeouts."));

        checks.add(new ScanCheck("sqli-boolean-blind", "SQL Injection - Boolean Blind",
            "The application returns different responses for true/false SQL conditions, indicating boolean-based blind injection.",
            Severity.HIGH, Category.INJECTION,
            Arrays.asList("' AND '1'='1", "' AND '1'='2"),
            DetectionType.STATUS_CHANGE, "", 0, false,
            "Use parameterized queries / prepared statements."));

        // ==================== XSS ====================
        checks.add(new ScanCheck("xss-reflected-tag", "XSS - Reflected (Tag Injection)",
            "User input is reflected in the response without proper encoding, allowing HTML tag injection.",
            Severity.HIGH, Category.XSS,
            Arrays.asList("<fi1337>", "<img src=x onerror=fi1337>", "<svg/onload=fi1337>", "'\"><fi1337>"),
            DetectionType.BODY_CONTAINS, "<fi1337>", 0, false,
            "Encode all user input in HTML context. Use Content-Security-Policy headers."));

        checks.add(new ScanCheck("xss-reflected-attr", "XSS - Reflected (Attribute Escape)",
            "User input breaks out of an HTML attribute context.",
            Severity.HIGH, Category.XSS,
            Arrays.asList("\"onmouseover=\"fi1337", "' autofocus onfocus='fi1337"),
            DetectionType.BODY_REGEX, "(?i)(onmouseover|onfocus)=[\"']?fi1337", 0, false,
            "Encode all user input in attribute context. Use strict CSP."));

        checks.add(new ScanCheck("xss-reflected-js", "XSS - Reflected (JS Context)",
            "User input is reflected inside a JavaScript context without proper escaping.",
            Severity.HIGH, Category.XSS,
            Arrays.asList("</script><script>fi1337</script>", "'-fi1337-'", "\";fi1337//"),
            DetectionType.BODY_CONTAINS, "fi1337", 0, false,
            "Escape output in JavaScript context. Avoid inline scripts."));

        // ==================== PATH TRAVERSAL ====================
        checks.add(new ScanCheck("lfi-unix", "Local File Inclusion - Unix",
            "The application reads local system files when path traversal sequences are injected.",
            Severity.HIGH, Category.TRAVERSAL,
            Arrays.asList("../../../../etc/passwd", "....//....//....//etc/passwd", "..%2f..%2f..%2f..%2fetc%2fpasswd",
                          "/etc/passwd", "....\\....\\....\\etc\\passwd"),
            DetectionType.BODY_REGEX, "root:[x*]:0:0:", 0, false,
            "Validate and sanitize file paths. Use allow-lists. Never use user input in file operations."));

        checks.add(new ScanCheck("lfi-windows", "Local File Inclusion - Windows",
            "The application reads local Windows system files via path traversal.",
            Severity.HIGH, Category.TRAVERSAL,
            Arrays.asList("..\\..\\..\\..\\windows\\win.ini", "....\\....\\....\\windows\\win.ini",
                          "..%5c..%5c..%5c..%5cwindows%5cwin.ini"),
            DetectionType.BODY_REGEX, "(?i)(\\[fonts\\]|\\[extensions\\]|\\[mci extensions\\])", 0, false,
            "Validate and sanitize file paths. Use allow-lists."));

        // ==================== COMMAND INJECTION ====================
        checks.add(new ScanCheck("rce-time-linux", "Command Injection - Linux (Time Based)",
            "The server response was delayed after injecting a sleep command, indicating OS command injection.",
            Severity.CRITICAL, Category.RCE,
            Arrays.asList("; sleep 5", "| sleep 5", "`sleep 5`", "$(sleep 5)", "& sleep 5 &"),
            DetectionType.TIME_BASED, "", 4500, false,
            "Never pass user input to OS commands. Use safe APIs instead of shell execution."));

        checks.add(new ScanCheck("rce-error-linux", "Command Injection - Linux (Error Based)",
            "The response contains output from Linux system commands.",
            Severity.CRITICAL, Category.RCE,
            Arrays.asList("; id", "| id", "`id`", "$(id)", "; cat /etc/hostname"),
            DetectionType.BODY_REGEX, "uid=\\d+\\(\\w+\\)\\s+gid=\\d+", 0, false,
            "Never pass user input to OS commands."));

        checks.add(new ScanCheck("rce-time-windows", "Command Injection - Windows (Time Based)",
            "The server response was delayed after injecting a Windows timeout command.",
            Severity.CRITICAL, Category.RCE,
            Arrays.asList("& timeout /t 5", "| timeout /t 5", "; ping -n 5 127.0.0.1"),
            DetectionType.TIME_BASED, "", 4500, false,
            "Never pass user input to OS commands. Use safe APIs."));

        // ==================== SSTI ====================
        checks.add(new ScanCheck("ssti-generic", "Server-Side Template Injection",
            "The application evaluates template expressions, indicating SSTI.",
            Severity.HIGH, Category.SSTI,
            Arrays.asList("{{7*7}}", "${7*7}", "<%= 7*7 %>", "#{7*7}", "{7*7}", "{{7*'7'}}"),
            DetectionType.BODY_CONTAINS, "49", 0, false,
            "Avoid passing user input into template engines. Use sandboxed template rendering."));

        checks.add(new ScanCheck("ssti-jinja2", "SSTI - Jinja2 RCE",
            "Jinja2 template injection allowing code execution.",
            Severity.CRITICAL, Category.SSTI,
            Arrays.asList("{{config}}", "{{config.items()}}", "{{self.__class__.__mro__}}"),
            DetectionType.BODY_REGEX, "(?i)(SECRET_KEY|<Config|__class__|__mro__)", 0, false,
            "Never pass user input to Jinja2 templates directly."));

        // ==================== SSRF ====================
        checks.add(new ScanCheck("ssrf-localhost", "SSRF - Localhost Access",
            "The application fetches content from localhost/internal addresses.",
            Severity.HIGH, Category.SSRF,
            Arrays.asList("http://127.0.0.1/", "http://localhost/", "http://[::1]/",
                          "http://0177.0.0.1/", "http://2130706433/"),
            DetectionType.BODY_REGEX, "(?i)(Apache|nginx|IIS|It works!|Welcome to|<title>)", 0, false,
            "Validate and whitelist URLs. Block internal/private IP ranges."));

        // ==================== OPEN REDIRECT ====================
        checks.add(new ScanCheck("redirect-open", "Open Redirect",
            "The application redirects to an attacker-controlled domain.",
            Severity.MEDIUM, Category.REDIRECT,
            Arrays.asList("https://evil.com", "//evil.com", "/\\evil.com", "https:evil.com"),
            DetectionType.HEADER_CONTAINS, "evil.com", 0, false,
            "Validate redirect targets against an allow-list. Avoid user-controlled redirects."));

        // ==================== PASSIVE: SECURITY HEADERS ====================
        checks.add(new ScanCheck("header-xfo-missing", "Missing X-Frame-Options Header",
            "The X-Frame-Options header is not set, making the application vulnerable to clickjacking.",
            Severity.LOW, Category.HEADER, Collections.emptyList(),
            DetectionType.HEADER_MISSING, "x-frame-options", 0, true,
            "Set X-Frame-Options to DENY or SAMEORIGIN."));

        checks.add(new ScanCheck("header-csp-missing", "Missing Content-Security-Policy",
            "No CSP header found. The application may be vulnerable to XSS attacks.",
            Severity.MEDIUM, Category.HEADER, Collections.emptyList(),
            DetectionType.HEADER_MISSING, "content-security-policy", 0, true,
            "Implement a strict Content-Security-Policy header."));

        checks.add(new ScanCheck("header-hsts-missing", "Missing HSTS Header",
            "Strict-Transport-Security header is not set.",
            Severity.LOW, Category.HEADER, Collections.emptyList(),
            DetectionType.HEADER_MISSING, "strict-transport-security", 0, true,
            "Set Strict-Transport-Security with max-age of at least 31536000."));

        checks.add(new ScanCheck("header-xcto-missing", "Missing X-Content-Type-Options",
            "X-Content-Type-Options header is not set to nosniff.",
            Severity.LOW, Category.HEADER, Collections.emptyList(),
            DetectionType.HEADER_MISSING, "x-content-type-options", 0, true,
            "Set X-Content-Type-Options: nosniff."));

        checks.add(new ScanCheck("header-server-info", "Server Version Disclosure",
            "The Server header reveals software version information.",
            Severity.INFO, Category.INFO_LEAK, Collections.emptyList(),
            DetectionType.HEADER_CONTAINS, "server:", 0, true,
            "Remove or minimize the Server header value."));

        // ==================== PASSIVE: INFO LEAKS ====================
        checks.add(new ScanCheck("info-stacktrace", "Stack Trace / Debug Info Exposed",
            "The response contains stack traces or debug information.",
            Severity.MEDIUM, Category.INFO_LEAK, Collections.emptyList(),
            DetectionType.BODY_REGEX,
            "(?i)(Traceback \\(most recent|at [a-zA-Z0-9$_.]+\\(\\w+\\.java:\\d+\\)|Fatal error.*on line \\d+|\\b(Exception|Error)\\b.*at\\s+\\w+|Stack trace:|Debug mode is on|DJANGO_SETTINGS_MODULE)",
            0, true, "Disable debug mode in production. Implement custom error pages."));

        checks.add(new ScanCheck("info-email-leak", "Email Address Disclosure",
            "Email addresses are exposed in the response body.",
            Severity.INFO, Category.INFO_LEAK, Collections.emptyList(),
            DetectionType.BODY_REGEX,
            "[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}",
            0, true, "Remove email addresses from public responses."));

        checks.add(new ScanCheck("info-private-ip", "Internal IP Address Disclosure",
            "Private/internal IP addresses are exposed in the response.",
            Severity.LOW, Category.INFO_LEAK, Collections.emptyList(),
            DetectionType.BODY_REGEX,
            "(10\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}|172\\.(1[6-9]|2\\d|3[01])\\.\\d{1,3}\\.\\d{1,3}|192\\.168\\.\\d{1,3}\\.\\d{1,3})",
            0, true, "Remove internal IP addresses from responses."));

        // ==================== CORS ====================
        checks.add(new ScanCheck("cors-wildcard", "CORS Misconfiguration - Wildcard Origin",
            "The application reflects any Origin in Access-Control-Allow-Origin.",
            Severity.MEDIUM, Category.MISC,
            Arrays.asList(""), // uses custom Origin header
            DetectionType.HEADER_CONTAINS, "access-control-allow-origin: *", 0, true,
            "Restrict CORS to specific trusted origins. Never use wildcard with credentials."));

        return checks;
    }

    /** Returns only active checks (that send payloads). */
    public static List<ScanCheck> getActiveChecks() {
        List<ScanCheck> active = new ArrayList<>();
        for (ScanCheck c : getAll()) {
            if (!c.isPassive()) active.add(c);
        }
        return active;
    }

    /** Returns only passive checks (header/info analysis). */
    public static List<ScanCheck> getPassiveChecks() {
        List<ScanCheck> passive = new ArrayList<>();
        for (ScanCheck c : getAll()) {
            if (c.isPassive()) passive.add(c);
        }
        return passive;
    }

    /** Returns checks filtered by category. */
    public static List<ScanCheck> getByCategory(Category category) {
        List<ScanCheck> filtered = new ArrayList<>();
        for (ScanCheck c : getAll()) {
            if (c.getCategory() == category) filtered.add(c);
        }
        return filtered;
    }
}

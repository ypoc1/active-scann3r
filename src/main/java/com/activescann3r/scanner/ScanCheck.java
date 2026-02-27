package com.activescann3r.scanner;

import java.util.List;
import java.util.regex.Pattern;

/**
 * Represents a single active scan check with payloads and detection logic.
 */
public class ScanCheck {

    public enum Severity { CRITICAL, HIGH, MEDIUM, LOW, INFO }
    public enum Category { INJECTION, XSS, TRAVERSAL, RCE, SSTI, SSRF, REDIRECT, HEADER, INFO_LEAK, MISC }
    public enum DetectionType { 
        BODY_CONTAINS,      // Response body contains string
        BODY_REGEX,         // Response body matches regex
        STATUS_CHANGE,      // Status code differs from baseline
        TIME_BASED,         // Response time exceeds threshold (ms)
        HEADER_CONTAINS,    // Response header contains string
        HEADER_MISSING,     // Response header is missing (passive)
        BODY_NOT_CONTAINS   // Response body does NOT contain (for boolean blind)
    }

    private final String id;
    private final String name;
    private final String description;
    private final Severity severity;
    private final Category category;
    private final List<String> payloads;
    private final DetectionType detectionType;
    private final String detectionValue; // string/regex/header name depending on type
    private final long timeThresholdMs;  // for TIME_BASED detection
    private final boolean passive;       // passive checks don't send payloads
    private final String remediation;

    public ScanCheck(String id, String name, String description, Severity severity, Category category,
                     List<String> payloads, DetectionType detectionType, String detectionValue,
                     long timeThresholdMs, boolean passive, String remediation) {
        this.id = id;
        this.name = name;
        this.description = description;
        this.severity = severity;
        this.category = category;
        this.payloads = payloads;
        this.detectionType = detectionType;
        this.detectionValue = detectionValue;
        this.timeThresholdMs = timeThresholdMs;
        this.passive = passive;
        this.remediation = remediation;
    }

    public String getId() { return id; }
    public String getName() { return name; }
    public String getDescription() { return description; }
    public Severity getSeverity() { return severity; }
    public Category getCategory() { return category; }
    public List<String> getPayloads() { return payloads; }
    public DetectionType getDetectionType() { return detectionType; }
    public String getDetectionValue() { return detectionValue; }
    public long getTimeThresholdMs() { return timeThresholdMs; }
    public boolean isPassive() { return passive; }
    public String getRemediation() { return remediation; }

    /**
     * Checks if a response matches the detection criteria.
     */
    public boolean matches(String responseBody, String responseHeaders, int statusCode,
                          long responseTimeMs, int baselineStatus) {
        switch (detectionType) {
            case BODY_CONTAINS:
                return responseBody != null && responseBody.contains(detectionValue);
            case BODY_NOT_CONTAINS:
                return responseBody != null && !responseBody.contains(detectionValue);
            case BODY_REGEX:
                return responseBody != null && Pattern.compile(detectionValue, Pattern.CASE_INSENSITIVE).matcher(responseBody).find();
            case STATUS_CHANGE:
                return statusCode != baselineStatus;
            case TIME_BASED:
                return responseTimeMs >= timeThresholdMs;
            case HEADER_CONTAINS:
                return responseHeaders != null && responseHeaders.toLowerCase().contains(detectionValue.toLowerCase());
            case HEADER_MISSING:
                return responseHeaders == null || !responseHeaders.toLowerCase().contains(detectionValue.toLowerCase());
            default:
                return false;
        }
    }

    @Override
    public String toString() {
        return "[" + severity + "] " + name;
    }
}

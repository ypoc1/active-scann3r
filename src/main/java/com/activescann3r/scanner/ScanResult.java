package com.activescann3r.scanner;

/**
 * Represents a single finding from the active scanner.
 */
public class ScanResult {

    private final String checkId;
    private final String checkName;
    private final ScanCheck.Severity severity;
    private final ScanCheck.Category category;
    private final String parameter;      // which parameter was tested
    private final String payload;        // which payload triggered the finding
    private final String url;            // target URL
    private final int statusCode;
    private final long responseTimeMs;
    private final String evidence;       // matched string/header
    private final String description;
    private final String remediation;
    private final byte[] request;
    private final byte[] response;

    public ScanResult(String checkId, String checkName, ScanCheck.Severity severity,
                      ScanCheck.Category category, String parameter, String payload,
                      String url, int statusCode, long responseTimeMs, String evidence,
                      String description, String remediation, byte[] request, byte[] response) {
        this.checkId = checkId;
        this.checkName = checkName;
        this.severity = severity;
        this.category = category;
        this.parameter = parameter;
        this.payload = payload;
        this.url = url;
        this.statusCode = statusCode;
        this.responseTimeMs = responseTimeMs;
        this.evidence = evidence;
        this.description = description;
        this.remediation = remediation;
        this.request = request;
        this.response = response;
    }

    public String getCheckId() { return checkId; }
    public String getCheckName() { return checkName; }
    public ScanCheck.Severity getSeverity() { return severity; }
    public ScanCheck.Category getCategory() { return category; }
    public String getParameter() { return parameter; }
    public String getPayload() { return payload; }
    public String getUrl() { return url; }
    public int getStatusCode() { return statusCode; }
    public long getResponseTimeMs() { return responseTimeMs; }
    public String getEvidence() { return evidence; }
    public String getDescription() { return description; }
    public String getRemediation() { return remediation; }
    public byte[] getRequest() { return request; }
    public byte[] getResponse() { return response; }
}

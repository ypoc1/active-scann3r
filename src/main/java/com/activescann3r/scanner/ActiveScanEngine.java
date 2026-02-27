package com.activescann3r.scanner;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.activescann3r.util.HttpUtils;

import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

/**
 * Active scan engine that tests a target request against built-in checks.
 * Sends baseline request first, then injects payloads into each parameter
 * and checks responses for vulnerability indicators.
 */
public class ActiveScanEngine {

    private final MontoyaApi api;
    private final AtomicBoolean stopped = new AtomicBoolean(false);
    private final AtomicInteger completedCount = new AtomicInteger(0);
    private final AtomicInteger totalCount = new AtomicInteger(0);
    private final List<ScanResult> results = new CopyOnWriteArrayList<>();

    private Consumer<ScanResult> onFinding;
    private Consumer<int[]> onProgress;
    private Consumer<String> onStatus;

    private long requestDelayMs = 100; // Default 100ms between requests

    public ActiveScanEngine(MontoyaApi api) {
        this.api = api;
    }

    public void setOnFinding(Consumer<ScanResult> cb) { this.onFinding = cb; }
    public void setOnProgress(Consumer<int[]> cb) { this.onProgress = cb; }
    public void setOnStatus(Consumer<String> cb) { this.onStatus = cb; }
    public void setRequestDelayMs(long ms) { this.requestDelayMs = ms; }
    public void stop() { stopped.set(true); }
    public List<ScanResult> getResults() { return List.copyOf(results); }

    /**
     * Runs a full active scan on the given request.
     * @param rawRequest the base HTTP request (with or without § markers)
     * @param checks list of checks to run
     * @param threadCount concurrent threads
     */
    public void start(String rawRequest, List<ScanCheck> checks, int threadCount) {
        stopped.set(false);
        completedCount.set(0);
        results.clear();

        String cleanRequest = HttpUtils.clearMarkers(rawRequest);
        String host = HttpUtils.parseHost(cleanRequest);
        int port = HttpUtils.parsePort(cleanRequest);
        boolean useHttps = HttpUtils.isHttps(cleanRequest);

        // Extract URL for reporting
        String requestLine = cleanRequest.split("\\r?\\n", 2)[0];
        String url = (useHttps ? "https://" : "http://") + host + 
            (port != 443 && port != 80 ? ":" + port : "");
        String[] rlParts = requestLine.split("\\s+", 3);
        if (rlParts.length >= 2) url += rlParts[1];

        // Separate passive and active checks
        List<ScanCheck> passiveChecks = new ArrayList<>();
        List<ScanCheck> activeChecks = new ArrayList<>();
        for (ScanCheck c : checks) {
            if (c.isPassive()) passiveChecks.add(c);
            else activeChecks.add(c);
        }

        // Detect parameters to test
        List<String> paramNames = extractParamNames(cleanRequest);

        // Calculate total: passive checks + (active checks × params × avg payloads)
        int activeTotal = 0;
        for (ScanCheck c : activeChecks) {
            activeTotal += c.getPayloads().size() * Math.max(1, paramNames.size());
        }
        totalCount.set(passiveChecks.size() + activeTotal);

        final String targetUrl = url;

        Thread worker = new Thread(() -> {
            try {
                // 1. Send baseline request
                updateStatus("Sending baseline request...");
                BaselineInfo baseline = sendBaseline(cleanRequest, host, port, useHttps);
                if (baseline == null) {
                    updateStatus("Error: baseline request failed");
                    return;
                }

                // 2. Run passive checks on baseline response
                updateStatus("Running passive checks...");
                runPassiveChecks(passiveChecks, baseline, targetUrl);

                // 3. Run active checks
                if (!activeChecks.isEmpty() && !paramNames.isEmpty()) {
                    updateStatus("Running active checks (" + activeChecks.size() + " checks × " + paramNames.size() + " params)...");
                    runActiveChecks(activeChecks, cleanRequest, paramNames, host, port, useHttps, 
                                   baseline, targetUrl, threadCount);
                } else if (paramNames.isEmpty()) {
                    updateStatus("No parameters found for active scanning.");
                }

                int findings = results.size();
                updateStatus("Scan complete — " + findings + " finding" + (findings != 1 ? "s" : "") + " (" + completedCount.get() + " tests)");

            } catch (Exception e) {
                updateStatus("Error: " + e.getMessage());
            }
        }, "ActiveScan-Worker");
        worker.setDaemon(true);
        worker.start();
    }

    private static class BaselineInfo {
        final int statusCode;
        final int responseLength;
        final String responseBody;
        final String responseHeaders;
        final byte[] rawResponse;

        BaselineInfo(int statusCode, int responseLength, String responseBody, 
                     String responseHeaders, byte[] rawResponse) {
            this.statusCode = statusCode;
            this.responseLength = responseLength;
            this.responseBody = responseBody;
            this.responseHeaders = responseHeaders;
            this.rawResponse = rawResponse;
        }
    }

    private BaselineInfo sendBaseline(String rawRequest, String host, int port, boolean useHttps) {
        try {
            rawRequest = HttpUtils.updateContentLength(rawRequest);
            HttpRequest req = HttpRequest.httpRequest(
                burp.api.montoya.http.HttpService.httpService(host, port, useHttps),
                burp.api.montoya.core.ByteArray.byteArray(rawRequest.getBytes(StandardCharsets.UTF_8)));
            HttpRequestResponse resp = api.http().sendRequest(req);
            if (resp.response() == null) return null;

            byte[] respBytes = resp.response().toByteArray().getBytes();
            String respStr = new String(respBytes, StandardCharsets.UTF_8);
            int headerEnd = respStr.indexOf("\r\n\r\n");
            String headers = headerEnd > 0 ? respStr.substring(0, headerEnd) : respStr;
            String body = headerEnd > 0 ? respStr.substring(headerEnd + 4) : "";

            return new BaselineInfo(resp.response().statusCode(), respBytes.length, body, headers, respBytes);
        } catch (Exception e) {
            api.logging().logToError("Baseline failed: " + e.getMessage());
            return null;
        }
    }

    private void runPassiveChecks(List<ScanCheck> checks, BaselineInfo baseline, String url) {
        for (ScanCheck check : checks) {
            if (stopped.get()) break;
            boolean found = check.matches(baseline.responseBody, baseline.responseHeaders,
                                          baseline.statusCode, 0, baseline.statusCode);
            if (found) {
                String evidence = extractEvidence(check, baseline.responseBody, baseline.responseHeaders);
                ScanResult result = new ScanResult(
                    check.getId(), check.getName(), check.getSeverity(), check.getCategory(),
                    "(passive)", "", url, baseline.statusCode, 0, evidence,
                    check.getDescription(), check.getRemediation(), null, baseline.rawResponse);
                results.add(result);
                if (onFinding != null) onFinding.accept(result);
            }
            completedCount.incrementAndGet();
            reportProgress();
        }
    }

    private void runActiveChecks(List<ScanCheck> activeChecks, String baseRequest,
                                 List<String> paramNames, String host, int port, boolean useHttps,
                                 BaselineInfo baseline, String url, int threadCount) {
        ExecutorService pool = new ThreadPoolExecutor(
            threadCount, threadCount, 0L, TimeUnit.MILLISECONDS,
            new LinkedBlockingQueue<>(threadCount * 3),
            new ThreadPoolExecutor.CallerRunsPolicy());

        for (ScanCheck check : activeChecks) {
            if (stopped.get()) break;
            for (String paramName : paramNames) {
                if (stopped.get()) break;
                for (String payload : check.getPayloads()) {
                    if (stopped.get()) break;
                    pool.submit(() -> {
                        if (stopped.get()) return;
                        testPayload(check, baseRequest, paramName, payload, host, port, useHttps, baseline, url);
                    });
                }
            }
        }

        pool.shutdown();
        try { pool.awaitTermination(Long.MAX_VALUE, TimeUnit.MILLISECONDS); }
        catch (InterruptedException e) { Thread.currentThread().interrupt(); }
    }

    private void testPayload(ScanCheck check, String baseRequest, String paramName,
                             String payload, String host, int port, boolean useHttps,
                             BaselineInfo baseline, String url) {
        try {
            // Rate limiting
            if (requestDelayMs > 0) Thread.sleep(requestDelayMs);

            String modifiedRequest = injectPayload(baseRequest, paramName, payload);
            modifiedRequest = HttpUtils.updateContentLength(modifiedRequest);
            byte[] reqBytes = modifiedRequest.getBytes(StandardCharsets.UTF_8);

            HttpRequest req = HttpRequest.httpRequest(
                burp.api.montoya.http.HttpService.httpService(host, port, useHttps),
                burp.api.montoya.core.ByteArray.byteArray(reqBytes));

            long start = System.currentTimeMillis();
            HttpRequestResponse resp = api.http().sendRequest(req);
            long elapsed = System.currentTimeMillis() - start;

            if (resp.response() != null) {
                byte[] respBytes = resp.response().toByteArray().getBytes();
                String respStr = new String(respBytes, StandardCharsets.UTF_8);
                int headerEnd = respStr.indexOf("\r\n\r\n");
                String headers = headerEnd > 0 ? respStr.substring(0, headerEnd) : respStr;
                String body = headerEnd > 0 ? respStr.substring(headerEnd + 4) : "";
                int status = resp.response().statusCode();

                boolean found = check.matches(body, headers, status, elapsed, baseline.statusCode);
                if (found) {
                    String evidence = extractEvidence(check, body, headers);
                    ScanResult result = new ScanResult(
                        check.getId(), check.getName(), check.getSeverity(), check.getCategory(),
                        paramName, payload, url, status, elapsed, evidence,
                        check.getDescription(), check.getRemediation(), reqBytes, respBytes);
                    results.add(result);
                    if (onFinding != null) onFinding.accept(result);
                }
            }
        } catch (Exception e) {
            // Silently skip failed requests
        }

        completedCount.incrementAndGet();
        reportProgress();
    }

    /**
     * Injects payload into a specific parameter in the request.
     */
    private String injectPayload(String rawRequest, String paramName, String payload) {
        // Try to replace in query string
        String result = rawRequest;
        // Pattern: paramName=value (in URL or body)
        java.util.regex.Pattern p = java.util.regex.Pattern.compile(
            "(" + java.util.regex.Pattern.quote(paramName) + "=)([^&\\s]*)");
        java.util.regex.Matcher m = p.matcher(result);
        if (m.find()) {
            result = m.replaceFirst("$1" + java.util.regex.Matcher.quoteReplacement(payload));
        }
        return result;
    }

    /**
     * Extracts parameter names from query string and POST body.
     */
    private List<String> extractParamNames(String rawRequest) {
        List<String> names = new ArrayList<>();
        // Query params
        Map<String, String> queryParams = HttpUtils.parseQueryParams(rawRequest.split("\\r?\\n", 2)[0]);
        names.addAll(queryParams.keySet());
        // POST body params
        int bodySep = rawRequest.indexOf("\r\n\r\n");
        if (bodySep < 0) bodySep = rawRequest.indexOf("\n\n");
        if (bodySep >= 0) {
            String sep = rawRequest.indexOf("\r\n\r\n") >= 0 ? "\r\n\r\n" : "\n\n";
            String body = rawRequest.substring(bodySep + sep.length()).trim();
            if (!body.isEmpty() && !body.startsWith("{") && !body.startsWith("<")) {
                for (String pair : body.split("&")) {
                    int eq = pair.indexOf('=');
                    if (eq > 0) {
                        String name = pair.substring(0, eq);
                        if (!names.contains(name)) names.add(name);
                    }
                }
            }
        }
        return names;
    }

    private String extractEvidence(ScanCheck check, String body, String headers) {
        switch (check.getDetectionType()) {
            case BODY_CONTAINS:
                return "Body contains: " + check.getDetectionValue();
            case BODY_REGEX:
                try {
                    java.util.regex.Matcher m = java.util.regex.Pattern.compile(check.getDetectionValue(),
                        java.util.regex.Pattern.CASE_INSENSITIVE).matcher(body != null ? body : "");
                    if (m.find()) return "Matched: " + truncate(m.group(), 100);
                } catch (Exception ignored) {}
                return "Regex matched";
            case HEADER_MISSING:
                return "Header not found: " + check.getDetectionValue();
            case HEADER_CONTAINS:
                return "Header found: " + check.getDetectionValue();
            case TIME_BASED:
                return "Response delayed >" + check.getTimeThresholdMs() + "ms";
            case STATUS_CHANGE:
                return "Status code changed from baseline";
            default:
                return "";
        }
    }

    private static String truncate(String s, int max) {
        return s.length() <= max ? s : s.substring(0, max - 3) + "...";
    }

    private void reportProgress() {
        if (onProgress != null) onProgress.accept(new int[]{completedCount.get(), totalCount.get()});
    }

    private void updateStatus(String msg) {
        if (onStatus != null) onStatus.accept(msg);
    }
}

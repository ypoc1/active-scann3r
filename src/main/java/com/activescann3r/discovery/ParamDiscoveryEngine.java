package com.activescann3r.discovery;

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
 * Engine for discovering hidden parameters by fuzzing parameter names.
 * Sends baseline request, then tests each candidate parameter name,
 * comparing response length/status to detect parameters that cause a change.
 */
public class ParamDiscoveryEngine {

    private final MontoyaApi api;
    private final AtomicBoolean stopped = new AtomicBoolean(false);
    private final AtomicInteger completedCount = new AtomicInteger(0);
    private int totalCount = 0;

    private Consumer<ParamDiscoveryResult> onResult;
    private Consumer<int[]> onProgress;

    /** Represents a discovered parameter */
    public static class ParamDiscoveryResult {
        public final String paramName;
        public final int statusCode;
        public final int responseLength;
        public final long timeMs;
        public final boolean interesting; // differs from baseline
        public final String reason;

        public ParamDiscoveryResult(String paramName, int statusCode, int responseLength,
                                     long timeMs, boolean interesting, String reason) {
            this.paramName = paramName;
            this.statusCode = statusCode;
            this.responseLength = responseLength;
            this.timeMs = timeMs;
            this.interesting = interesting;
            this.reason = reason;
        }
    }

    public ParamDiscoveryEngine(MontoyaApi api) {
        this.api = api;
    }

    public void setOnResult(Consumer<ParamDiscoveryResult> onResult) { this.onResult = onResult; }
    public void setOnProgress(Consumer<int[]> onProgress) { this.onProgress = onProgress; }

    public void stop() { stopped.set(true); }

    /**
     * Starts parameter discovery.
     * @param rawRequest base request (without § markers)
     * @param paramNames list of parameter names to test
     * @param location "query" or "body"
     * @param testValue value to use for each parameter (e.g., "1", "test")
     * @param threadCount number of threads
     */
    public void start(String rawRequest, List<String> paramNames, String location,
                      String testValue, int threadCount) {
        stopped.set(false);
        completedCount.set(0);
        totalCount = paramNames.size();

        String host = HttpUtils.parseHost(rawRequest);
        int port = HttpUtils.parsePort(rawRequest);
        boolean useHttps = HttpUtils.isHttps(rawRequest);

        // Send baseline request first
        int baselineStatus = 0;
        int baselineLength = 0;
        try {
            String cleanRequest = HttpUtils.clearMarkers(rawRequest);
            cleanRequest = HttpUtils.updateContentLength(cleanRequest);
            HttpRequest httpReq = HttpRequest.httpRequest(
                burp.api.montoya.http.HttpService.httpService(host, port, useHttps),
                burp.api.montoya.core.ByteArray.byteArray(cleanRequest.getBytes(StandardCharsets.UTF_8)));
            HttpRequestResponse baselineResp = api.http().sendRequest(httpReq);
            if (baselineResp.response() != null) {
                baselineStatus = baselineResp.response().statusCode();
                baselineLength = baselineResp.response().toByteArray().getBytes().length;
            }
        } catch (Exception e) {
            api.logging().logToError("Baseline request failed: " + e.getMessage());
        }

        final int bStatus = baselineStatus;
        final int bLength = baselineLength;

        ExecutorService pool = Executors.newFixedThreadPool(Math.min(threadCount, 50));

        for (String paramName : paramNames) {
            if (stopped.get()) break;
            pool.submit(() -> {
                if (stopped.get()) return;
                testParam(rawRequest, paramName, location, testValue, host, port, useHttps, bStatus, bLength);
            });
        }

        pool.shutdown();
        Thread waiter = new Thread(() -> {
            try { pool.awaitTermination(Long.MAX_VALUE, TimeUnit.MILLISECONDS); } catch (InterruptedException ignored) {}
        }, "ParamDiscovery-Waiter");
        waiter.setDaemon(true);
        waiter.start();
    }

    private void testParam(String rawRequest, String paramName, String location,
                           String testValue, String host, int port, boolean useHttps,
                           int baselineStatus, int baselineLength) {
        try {
            String modifiedRequest = injectParam(rawRequest, paramName, testValue, location);
            modifiedRequest = HttpUtils.updateContentLength(modifiedRequest);

            HttpRequest httpReq = HttpRequest.httpRequest(
                burp.api.montoya.http.HttpService.httpService(host, port, useHttps),
                burp.api.montoya.core.ByteArray.byteArray(modifiedRequest.getBytes(StandardCharsets.UTF_8)));

            long startTime = System.currentTimeMillis();
            HttpRequestResponse resp = api.http().sendRequest(httpReq);
            long elapsed = System.currentTimeMillis() - startTime;

            int statusCode = resp.response() != null ? resp.response().statusCode() : 0;
            int responseLength = resp.response() != null ? resp.response().toByteArray().getBytes().length : 0;

            // Determine if interesting
            boolean interesting = false;
            String reason = "";
            if (statusCode != baselineStatus) {
                interesting = true;
                reason = "Status changed: " + baselineStatus + " → " + statusCode;
            } else if (Math.abs(responseLength - baselineLength) > 50) {
                interesting = true;
                reason = "Length delta: " + (responseLength - baselineLength) + " bytes";
            } else if (elapsed > 5000) {
                interesting = true;
                reason = "Slow response: " + elapsed + "ms (possible blind injection)";
            }

            ParamDiscoveryResult result = new ParamDiscoveryResult(
                paramName, statusCode, responseLength, elapsed, interesting, reason);

            if (onResult != null) onResult.accept(result);
        } catch (Exception e) {
            ParamDiscoveryResult result = new ParamDiscoveryResult(
                paramName, 0, 0, 0, false, "Error: " + e.getMessage());
            if (onResult != null) onResult.accept(result);
        }

        int completed = completedCount.incrementAndGet();
        if (onProgress != null) onProgress.accept(new int[]{completed, totalCount});
    }

    /**
     * Injects a parameter into the request.
     */
    private String injectParam(String rawRequest, String paramName, String value, String location) {
        String clean = HttpUtils.clearMarkers(rawRequest);

        if ("query".equals(location)) {
            // Add to URL query string
            int lineEnd = clean.indexOf("\r\n");
            if (lineEnd == -1) lineEnd = clean.indexOf("\n");
            if (lineEnd == -1) return clean;

            String requestLine = clean.substring(0, lineEnd);
            String rest = clean.substring(lineEnd);
            int httpIdx = requestLine.lastIndexOf(" HTTP/");
            if (httpIdx < 0) return clean;

            String pathPart = requestLine.substring(0, httpIdx);
            String httpPart = requestLine.substring(httpIdx);
            char sep = pathPart.contains("?") ? '&' : '?';
            return pathPart + sep + paramName + "=" + value + httpPart + rest;
        } else {
            // Add to POST body
            int bodySep = clean.indexOf("\r\n\r\n");
            String sep = "\r\n\r\n";
            if (bodySep == -1) {
                bodySep = clean.indexOf("\n\n");
                sep = "\n\n";
            }
            if (bodySep == -1) return clean;

            String headers = clean.substring(0, bodySep);
            String body = clean.substring(bodySep + sep.length());
            String newParam = paramName + "=" + value;
            if (body.trim().isEmpty()) {
                body = newParam;
            } else {
                body = body + "&" + newParam;
            }
            return headers + sep + body;
        }
    }

    /** Built-in common parameter names for discovery. */
    public static List<String> getBuiltInParamNames() {
        return Arrays.asList(
            "id", "user", "username", "name", "email", "password", "pass", "passwd", "pwd",
            "token", "csrf", "csrf_token", "_token", "auth", "key", "api_key", "apikey",
            "secret", "session", "sid", "ssid", "jwt", "access_token", "refresh_token",
            "admin", "debug", "test", "verbose", "dev", "internal", "hidden",
            "role", "type", "action", "cmd", "command", "exec", "run", "do",
            "file", "path", "dir", "folder", "filename", "filepath", "document",
            "url", "uri", "redirect", "redirect_url", "return_url", "next", "goto", "target",
            "page", "p", "pg", "offset", "limit", "size", "count", "num",
            "sort", "order", "orderby", "sort_by", "direction", "asc", "desc",
            "search", "q", "query", "keyword", "filter", "find", "s", "term",
            "lang", "language", "locale", "timezone", "tz",
            "format", "output", "response_type", "accept", "content_type",
            "callback", "jsonp", "cb",
            "v", "version", "ver", "api_version",
            "include", "exclude", "fields", "select", "expand", "embed",
            "view", "mode", "layout", "template", "theme",
            "category", "cat", "tag", "group", "status", "state",
            "from", "to", "start", "end", "date", "since", "until",
            "width", "height", "w", "h", "x", "y", "color", "bg",
            "ip", "host", "port", "domain", "server",
            "proxy", "forward", "xff", "client_ip", "remote_addr",
            "upload", "download", "export", "import", "backup",
            "config", "settings", "option", "param", "value", "data",
            "body", "content", "message", "text", "comment", "note", "description",
            "ref", "reference", "source", "origin", "referer",
            "wsdl", "wadl", "xml", "json", "yaml",
            "grant_type", "scope", "client_id", "client_secret", "code",
            "state", "nonce", "response_mode", "prompt", "login_hint"
        );
    }
}

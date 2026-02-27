package com.activescann3r.scanner;

import burp.api.montoya.MontoyaApi;
import com.activescann3r.ai.AiProvider;
import com.activescann3r.ai.AiScanAdvisor;
import com.activescann3r.discovery.ContentDiscoveryEngine;
import com.activescann3r.discovery.ContentDiscoveryEngine.ContentResult;
import com.activescann3r.util.HttpUtils;

import java.util.*;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

/**
 * Full Site Scan engine — combines Content Discovery + AI Smart Scan.
 *
 * Pipeline:
 *   1. Content Discovery → finds endpoints (200, 301, 302, 403)
 *   2. For each discovered endpoint → build GET request
 *   3. AI Smart Scan → selects relevant check categories per endpoint
 *   4. Active Scan → runs selected checks
 *   5. Aggregate all findings across all endpoints
 */
public class SiteScanEngine {

    private final MontoyaApi api;
    private final AtomicBoolean stopped = new AtomicBoolean(false);
    private final List<ScanResult> allFindings = new CopyOnWriteArrayList<>();
    private final List<EndpointScanStatus> endpointStatuses = new CopyOnWriteArrayList<>();

    private Consumer<SiteScanEvent> onEvent;
    private Consumer<String> onStatus;

    // Config
    private int scanThreads = 5;
    private long scanDelayMs = 100;
    private int discoveryThreads = 10;
    private boolean useAiSelection = true;

    public SiteScanEngine(MontoyaApi api) {
        this.api = api;
    }

    public void setOnEvent(Consumer<SiteScanEvent> cb) { this.onEvent = cb; }
    public void setOnStatus(Consumer<String> cb) { this.onStatus = cb; }
    public void setScanThreads(int t) { this.scanThreads = t; }
    public void setScanDelayMs(long ms) { this.scanDelayMs = ms; }
    public void setDiscoveryThreads(int t) { this.discoveryThreads = t; }
    public void setUseAiSelection(boolean use) { this.useAiSelection = use; }
    public void stop() { stopped.set(true); }
    public List<ScanResult> getAllFindings() { return List.copyOf(allFindings); }
    public List<EndpointScanStatus> getEndpointStatuses() { return List.copyOf(endpointStatuses); }

    /**
     * Starts a full site scan.
     *
     * @param host          target hostname
     * @param port          target port
     * @param useHttps      whether to use HTTPS
     * @param basePath      starting path (e.g., "/")
     * @param wordlist      directory/file names to discover
     * @param aiProvider    AI provider for smart check selection (nullable)
     */
    public void start(String host, int port, boolean useHttps, String basePath,
                      List<String> wordlist, AiProvider aiProvider) {
        stopped.set(false);
        allFindings.clear();
        endpointStatuses.clear();

        Thread worker = new Thread(() -> {
            try {
                // Phase 1: Content Discovery
                updateStatus("Phase 1: Discovering endpoints...");
                List<ContentResult> discovered = runDiscovery(host, port, useHttps, basePath, wordlist);

                if (stopped.get()) { updateStatus("Stopped"); return; }

                // Filter to scannable endpoints (200, 301, 302, 403 — skip 404s)
                List<ContentResult> scannable = new ArrayList<>();
                for (ContentResult r : discovered) {
                    if (r.statusCode == 200 || r.statusCode == 301 || r.statusCode == 302 || r.statusCode == 403) {
                        scannable.add(r);
                    }
                }

                fireEvent(SiteScanEvent.discoveryComplete(discovered.size(), scannable.size()));
                updateStatus("Phase 1 complete: " + discovered.size() + " found, " + scannable.size() + " scannable");

                if (scannable.isEmpty()) {
                    updateStatus("No scannable endpoints found.");
                    return;
                }

                // Phase 2: Scan each endpoint
                updateStatus("Phase 2: Scanning " + scannable.size() + " endpoints...");
                AtomicInteger scannedCount = new AtomicInteger(0);

                for (ContentResult endpoint : scannable) {
                    if (stopped.get()) break;

                    String endpointPath = endpoint.path;
                    EndpointScanStatus ess = new EndpointScanStatus(endpointPath, endpoint.statusCode);
                    endpointStatuses.add(ess);

                    updateStatus("Scanning [" + (scannedCount.get() + 1) + "/" + scannable.size() + "] " + endpointPath);
                    fireEvent(SiteScanEvent.endpointStarted(endpointPath, scannedCount.get() + 1, scannable.size()));

                    // Build a GET request for this endpoint
                    String rawRequest = buildRequest(host, port, useHttps, endpointPath);

                    // AI check selection (or all checks)
                    List<ScanCheck> checks;
                    if (useAiSelection && aiProvider != null) {
                        ess.status = "AI analyzing...";
                        fireEvent(SiteScanEvent.endpointAiAnalysis(endpointPath));
                        checks = getAiSelectedChecks(aiProvider, rawRequest, ess);
                    } else {
                        checks = BuiltInChecks.getAll();
                        ess.selectedCategories = "ALL";
                    }

                    if (stopped.get()) break;

                    // Run active scan on this endpoint
                    ess.status = "Scanning...";
                    ess.totalChecks = checks.size();
                    List<ScanResult> endpointFindings = scanEndpoint(rawRequest, checks, ess);

                    ess.findings = endpointFindings.size();
                    ess.status = "Done (" + endpointFindings.size() + " findings)";
                    allFindings.addAll(endpointFindings);

                    fireEvent(SiteScanEvent.endpointComplete(endpointPath, endpointFindings.size()));
                    scannedCount.incrementAndGet();
                }

                int totalFindings = allFindings.size();
                updateStatus("Site scan complete — " + scannable.size() + " endpoints, " +
                    totalFindings + " finding" + (totalFindings != 1 ? "s" : ""));
                fireEvent(SiteScanEvent.scanComplete(scannable.size(), totalFindings));

            } catch (Exception e) {
                updateStatus("Error: " + e.getMessage());
            }
        }, "SiteScan-Worker");
        worker.setDaemon(true);
        worker.start();
    }

    // --- Phase 1: Discovery ---

    private List<ContentResult> runDiscovery(String host, int port, boolean useHttps,
                                              String basePath, List<String> wordlist) {
        List<ContentResult> results = new CopyOnWriteArrayList<>();
        CountDownLatch latch = new CountDownLatch(1);

        ContentDiscoveryEngine discoveryEngine = new ContentDiscoveryEngine(api);
        discoveryEngine.setOnResult(result -> {
            results.add(result);
            fireEvent(SiteScanEvent.endpointDiscovered(result.path, result.statusCode));
        });
        discoveryEngine.setOnProgress(p -> {
            fireEvent(SiteScanEvent.discoveryProgress(p[0], p[1]));
        });
        discoveryEngine.setOnStatus(s -> {
            if (s.startsWith("Done")) latch.countDown();
        });
        discoveryEngine.setMaxDepth(2);
        discoveryEngine.setTestExtensions(true);

        discoveryEngine.start(host, port, useHttps, basePath, wordlist, discoveryThreads, true);

        try { latch.await(); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
        return results;
    }

    // --- Phase 2: AI + Scan per endpoint ---

    private List<ScanCheck> getAiSelectedChecks(AiProvider provider, String rawRequest, EndpointScanStatus ess) {
        try {
            AiScanAdvisor advisor = new AiScanAdvisor();
            AiScanAdvisor.SmartScanResult result = advisor.advise(provider, rawRequest);
            Set<ScanCheck.Category> categories = result.getCategories();

            ess.selectedCategories = categories.toString();
            ess.riskLevel = result.getRiskLevel();
            ess.aiReasoning = result.getReasoning();

            // Filter built-in checks by selected categories
            List<ScanCheck> filtered = new ArrayList<>();
            for (ScanCheck check : BuiltInChecks.getAll()) {
                if (categories.contains(check.getCategory())) {
                    filtered.add(check);
                }
            }
            return filtered;
        } catch (Exception e) {
            // AI failed — fallback to all checks
            ess.selectedCategories = "ALL (AI fallback)";
            return BuiltInChecks.getAll();
        }
    }

    private List<ScanResult> scanEndpoint(String rawRequest, List<ScanCheck> checks, EndpointScanStatus ess) {
        List<ScanResult> findings = new CopyOnWriteArrayList<>();
        CountDownLatch latch = new CountDownLatch(1);

        ActiveScanEngine engine = new ActiveScanEngine(api);
        engine.setRequestDelayMs(scanDelayMs);
        engine.setOnFinding(finding -> {
            findings.add(finding);
            fireEvent(SiteScanEvent.findingDiscovered(ess.path, finding));
        });
        engine.setOnProgress(p -> {
            ess.completedChecks = p[0];
            ess.totalChecks = p[1];
        });
        engine.setOnStatus(s -> {
            if (s.startsWith("Scan complete") || s.startsWith("Error") || s.startsWith("No parameters")) {
                latch.countDown();
            }
        });

        engine.start(rawRequest, checks, scanThreads);

        try { latch.await(); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }

        if (stopped.get()) engine.stop();
        return findings;
    }

    // --- Helpers ---

    private String buildRequest(String host, int port, boolean useHttps, String path) {
        String portStr = "";
        if ((useHttps && port != 443) || (!useHttps && port != 80)) {
            portStr = ":" + port;
        }
        return "GET " + path + " HTTP/1.1\r\n" +
               "Host: " + host + portStr + "\r\n" +
               "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36\r\n" +
               "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n" +
               "Accept-Language: en-US,en;q=0.5\r\n" +
               "Connection: close\r\n\r\n";
    }

    private void updateStatus(String msg) {
        if (onStatus != null) onStatus.accept(msg);
    }

    private void fireEvent(SiteScanEvent event) {
        if (onEvent != null) onEvent.accept(event);
    }

    // --- Event & Status classes ---

    /** Tracks the scan status per discovered endpoint. */
    public static class EndpointScanStatus {
        public final String path;
        public final int discoveryStatusCode;
        public String status = "Pending";
        public String selectedCategories = "";
        public String riskLevel = "";
        public String aiReasoning = "";
        public int totalChecks = 0;
        public int completedChecks = 0;
        public int findings = 0;

        public EndpointScanStatus(String path, int statusCode) {
            this.path = path;
            this.discoveryStatusCode = statusCode;
        }
    }

    /** Event emitted during the site scan for UI updates. */
    public static class SiteScanEvent {
        public enum Type {
            DISCOVERY_PROGRESS, ENDPOINT_DISCOVERED, DISCOVERY_COMPLETE,
            ENDPOINT_STARTED, ENDPOINT_AI_ANALYSIS, ENDPOINT_COMPLETE,
            FINDING_DISCOVERED, SCAN_COMPLETE
        }

        public final Type type;
        public final String path;
        public final int statusCode;
        public final int count1;
        public final int count2;
        public final ScanResult finding;

        private SiteScanEvent(Type type, String path, int statusCode, int count1, int count2, ScanResult finding) {
            this.type = type;
            this.path = path;
            this.statusCode = statusCode;
            this.count1 = count1;
            this.count2 = count2;
            this.finding = finding;
        }

        static SiteScanEvent discoveryProgress(int done, int total) {
            return new SiteScanEvent(Type.DISCOVERY_PROGRESS, null, 0, done, total, null);
        }
        static SiteScanEvent endpointDiscovered(String path, int status) {
            return new SiteScanEvent(Type.ENDPOINT_DISCOVERED, path, status, 0, 0, null);
        }
        static SiteScanEvent discoveryComplete(int totalFound, int scannable) {
            return new SiteScanEvent(Type.DISCOVERY_COMPLETE, null, 0, totalFound, scannable, null);
        }
        static SiteScanEvent endpointStarted(String path, int current, int total) {
            return new SiteScanEvent(Type.ENDPOINT_STARTED, path, 0, current, total, null);
        }
        static SiteScanEvent endpointAiAnalysis(String path) {
            return new SiteScanEvent(Type.ENDPOINT_AI_ANALYSIS, path, 0, 0, 0, null);
        }
        static SiteScanEvent endpointComplete(String path, int findingsCount) {
            return new SiteScanEvent(Type.ENDPOINT_COMPLETE, path, 0, findingsCount, 0, null);
        }
        static SiteScanEvent findingDiscovered(String path, ScanResult finding) {
            return new SiteScanEvent(Type.FINDING_DISCOVERED, path, 0, 0, 0, finding);
        }
        static SiteScanEvent scanComplete(int endpoints, int totalFindings) {
            return new SiteScanEvent(Type.SCAN_COMPLETE, null, 0, endpoints, totalFindings, null);
        }
    }
}

package com.activescann3r.discovery;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;

import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

/**
 * Recursive content discovery engine.
 * Bruteforces directories/files, then recursively scans found paths.
 */
public class ContentDiscoveryEngine {

    private final MontoyaApi api;
    private final AtomicBoolean stopped = new AtomicBoolean(false);
    private final AtomicInteger completedCount = new AtomicInteger(0);
    private final AtomicInteger totalCount = new AtomicInteger(0);
    private final Set<String> visitedPaths = ConcurrentHashMap.newKeySet();

    private Consumer<ContentResult> onResult;
    private Consumer<int[]> onProgress;
    private Consumer<String> onStatus;

    private int maxDepth = 3;
    private Set<Integer> interestingCodes = new HashSet<>(Arrays.asList(200, 201, 301, 302, 307, 308, 403));
    private Set<String> extensions = new HashSet<>(Arrays.asList("", ".php", ".html", ".js", ".json", ".xml", ".txt", ".bak", ".old", ".conf"));
    private boolean testExtensions = false;

    public static class ContentResult {
        public final String path;
        public final int statusCode;
        public final int responseLength;
        public final long timeMs;
        public final int depth;
        public final String redirect; // Location header if redirect

        public ContentResult(String path, int statusCode, int responseLength,
                             long timeMs, int depth, String redirect) {
            this.path = path;
            this.statusCode = statusCode;
            this.responseLength = responseLength;
            this.timeMs = timeMs;
            this.depth = depth;
            this.redirect = redirect;
        }
    }

    public ContentDiscoveryEngine(MontoyaApi api) {
        this.api = api;
    }

    public void setOnResult(Consumer<ContentResult> onResult) { this.onResult = onResult; }
    public void setOnProgress(Consumer<int[]> onProgress) { this.onProgress = onProgress; }
    public void setOnStatus(Consumer<String> onStatus) { this.onStatus = onStatus; }
    public void setMaxDepth(int maxDepth) { this.maxDepth = maxDepth; }
    public void setInterestingCodes(Set<Integer> codes) { this.interestingCodes = codes; }
    public void setTestExtensions(boolean test) { this.testExtensions = test; }
    public void setExtensions(Set<String> ext) { this.extensions = ext; }
    public void stop() { stopped.set(true); }

    /**
     * Start content discovery.
     * @param host target host
     * @param port target port
     * @param useHttps whether to use HTTPS
     * @param basePath starting path (e.g., "/")
     * @param wordlist directory/file names to test
     * @param threadCount number of threads
     * @param recursive whether to recursively scan found directories
     */
    public void start(String host, int port, boolean useHttps, String basePath,
                      List<String> wordlist, int threadCount, boolean recursive) {
        stopped.set(false);
        completedCount.set(0);
        totalCount.set(wordlist.size());
        visitedPaths.clear();

        ExecutorService pool = new ThreadPoolExecutor(
            threadCount, threadCount, 0L, TimeUnit.MILLISECONDS,
            new LinkedBlockingQueue<>(threadCount * 3),
            new ThreadPoolExecutor.CallerRunsPolicy());

        Thread worker = new Thread(() -> {
            try {
                scanDirectory(pool, host, port, useHttps, basePath, wordlist, 0, recursive);
                pool.shutdown();
                pool.awaitTermination(Long.MAX_VALUE, TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            if (onStatus != null) {
                onStatus.accept("Done — " + completedCount.get() + " paths tested, " + visitedPaths.size() + " found");
            }
        }, "ContentDiscovery-Worker");
        worker.setDaemon(true);
        worker.start();
    }

    private void scanDirectory(ExecutorService pool, String host, int port, boolean useHttps,
                               String basePath, List<String> wordlist, int depth, boolean recursive) {
        if (stopped.get() || depth > maxDepth) return;

        String normalizedBase = basePath.endsWith("/") ? basePath : basePath + "/";
        List<String> foundDirs = new CopyOnWriteArrayList<>();

        CountDownLatch latch = new CountDownLatch(wordlist.size());

        for (String word : wordlist) {
            if (stopped.get()) { latch.countDown(); continue; }

            pool.submit(() -> {
                try {
                    List<String> pathsToTest = new ArrayList<>();
                    pathsToTest.add(normalizedBase + word);
                    if (testExtensions) {
                        for (String ext : extensions) {
                            if (!ext.isEmpty()) {
                                pathsToTest.add(normalizedBase + word + ext);
                            }
                        }
                    }
                    // Also test as directory
                    pathsToTest.add(normalizedBase + word + "/");

                    for (String testPath : pathsToTest) {
                        if (stopped.get()) break;
                        if (!visitedPaths.add(testPath)) continue;

                        ContentResult result = probeUrl(host, port, useHttps, testPath, depth);
                        if (result != null && interestingCodes.contains(result.statusCode)) {
                            if (onResult != null) onResult.accept(result);

                            // Track directories for recursive scan
                            if (recursive && testPath.endsWith("/") &&
                                (result.statusCode == 200 || result.statusCode == 301 ||
                                 result.statusCode == 302 || result.statusCode == 403)) {
                                foundDirs.add(testPath);
                            }
                        }

                        completedCount.incrementAndGet();
                        if (onProgress != null) {
                            onProgress.accept(new int[]{completedCount.get(), totalCount.get()});
                        }
                    }
                } finally {
                    latch.countDown();
                }
            });
        }

        try { latch.await(); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }

        // Recursive scan found directories
        if (recursive && !stopped.get() && depth < maxDepth) {
            for (String dir : foundDirs) {
                if (stopped.get()) break;
                if (onStatus != null) {
                    onStatus.accept("Scanning depth " + (depth + 1) + ": " + dir);
                }
                totalCount.addAndGet(wordlist.size());
                scanDirectory(pool, host, port, useHttps, dir, wordlist, depth + 1, recursive);
            }
        }
    }

    private ContentResult probeUrl(String host, int port, boolean useHttps, String path, int depth) {
        try {
            String rawRequest = "GET " + path + " HTTP/1.1\r\n" +
                "Host: " + host + (port != 443 && port != 80 ? ":" + port : "") + "\r\n" +
                "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36\r\n" +
                "Accept: */*\r\n" +
                "Connection: close\r\n\r\n";

            HttpRequest httpReq = HttpRequest.httpRequest(
                burp.api.montoya.http.HttpService.httpService(host, port, useHttps),
                burp.api.montoya.core.ByteArray.byteArray(rawRequest.getBytes(StandardCharsets.UTF_8)));

            long startTime = System.currentTimeMillis();
            HttpRequestResponse resp = api.http().sendRequest(httpReq);
            long elapsed = System.currentTimeMillis() - startTime;

            if (resp.response() == null) return null;

            int statusCode = resp.response().statusCode();
            int length = resp.response().toByteArray().getBytes().length;

            // Extract Location header for redirects
            String redirect = "";
            if (statusCode >= 300 && statusCode < 400) {
                try {
                    redirect = resp.response().headerValue("Location");
                } catch (Exception ignored) {
                    redirect = "";
                }
                if (redirect == null) redirect = "";
            }

            return new ContentResult(path, statusCode, length, elapsed, depth, redirect);
        } catch (Exception e) {
            return null;
        }
    }
}

package com.activescann3r.scanner;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.TimeUnit;

/**
 * CLI wrapper for ProjectDiscovery's Nuclei scanner.
 * Calls nuclei as external process and parses JSONL output.
 */
public class NucleiProvider {

    private String nucleiPath;
    private Process currentProcess;

    public NucleiProvider() {
        this.nucleiPath = autoDetect();
    }

    public NucleiProvider(String path) {
        this.nucleiPath = path;
    }

    public String getNucleiPath() { return nucleiPath; }
    public void setNucleiPath(String path) { this.nucleiPath = path; }

    /**
     * Auto-detect nuclei binary in PATH and common locations.
     */
    public static String autoDetect() {
        String[] candidates = {
            "nuclei",
            "/opt/homebrew/bin/nuclei",
            "/usr/local/bin/nuclei",
            "/usr/bin/nuclei",
            System.getProperty("user.home") + "/go/bin/nuclei",
            System.getProperty("user.home") + "/.local/bin/nuclei"
        };

        for (String candidate : candidates) {
            try {
                ProcessBuilder pb = new ProcessBuilder(candidate, "-version");
                pb.redirectErrorStream(true);
                pb.environment().put("HISTFILE", "/dev/null");
                Process p = pb.start();
                boolean finished = p.waitFor(5, TimeUnit.SECONDS);
                if (finished && p.exitValue() == 0) {
                    return candidate;
                }
                p.destroyForcibly();
            } catch (Exception ignored) {}
        }
        return null;
    }

    /** Returns true if nuclei is available. */
    public boolean isAvailable() {
        return nucleiPath != null && !nucleiPath.isEmpty();
    }

    /** Get nuclei version string. */
    public String getVersion() {
        if (!isAvailable()) return "Not installed";
        try {
            ProcessBuilder pb = new ProcessBuilder(nucleiPath, "-version");
            pb.redirectErrorStream(true);
            Process p = pb.start();
            String output = readStream(p.getInputStream());
            p.waitFor(5, TimeUnit.SECONDS);
            return output.trim();
        } catch (Exception e) {
            return "Error: " + e.getMessage();
        }
    }

    /**
     * Run nuclei scan against a target URL.
     * @param targetUrl the URL to scan
     * @param templates template paths/tags (e.g., "cves/", "vulnerabilities/", "-tags oast")
     * @param severity minimum severity filter (critical,high,medium,low)
     * @param timeoutSeconds max scan duration
     * @param onFinding callback for each finding (called in real-time as results stream in)
     * @return list of all findings
     */
    public List<NucleiFinding> scan(String targetUrl, List<String> templates, 
                                     String severity, int timeoutSeconds,
                                     java.util.function.Consumer<NucleiFinding> onFinding) throws Exception {
        if (!isAvailable()) throw new IllegalStateException("Nuclei not found. Install: brew install nuclei");

        List<String> cmd = new ArrayList<>();
        cmd.add(nucleiPath);
        cmd.add("-u");
        cmd.add(targetUrl);
        cmd.add("-jsonl");
        cmd.add("-silent");
        cmd.add("-no-color");

        if (severity != null && !severity.isEmpty()) {
            cmd.add("-severity");
            cmd.add(severity);
        }

        for (String tmpl : templates) {
            if (tmpl.startsWith("-")) {
                // Raw flag like "-tags oast"
                String[] parts = tmpl.split("\\s+", 2);
                cmd.addAll(Arrays.asList(parts));
            } else {
                cmd.add("-t");
                cmd.add(tmpl);
            }
        }

        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.redirectErrorStream(false);
        pb.environment().put("HISTFILE", "/dev/null");
        pb.environment().put("HISTSIZE", "0");

        currentProcess = pb.start();
        List<NucleiFinding> findings = new ArrayList<>();

        // Read stdout (JSONL) in real-time
        Thread reader = new Thread(() -> {
            try (BufferedReader br = new BufferedReader(
                    new InputStreamReader(currentProcess.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = br.readLine()) != null) {
                    try {
                        NucleiFinding finding = parseFinding(line);
                        if (finding != null) {
                            findings.add(finding);
                            if (onFinding != null) onFinding.accept(finding);
                        }
                    } catch (Exception ignored) {}
                }
            } catch (IOException ignored) {}
        }, "Nuclei-Reader");
        reader.setDaemon(true);
        reader.start();

        // Wait with timeout
        boolean finished = currentProcess.waitFor(timeoutSeconds, TimeUnit.SECONDS);
        if (!finished) {
            currentProcess.destroyForcibly();
        }
        reader.join(3000);

        currentProcess = null;
        return findings;
    }

    /** Stop a running nuclei scan. */
    public void stop() {
        if (currentProcess != null) {
            currentProcess.destroyForcibly();
            currentProcess = null;
        }
    }

    /**
     * Parse a single JSONL line from nuclei output.
     */
    private NucleiFinding parseFinding(String jsonLine) {
        try {
            JsonObject obj = JsonParser.parseString(jsonLine).getAsJsonObject();

            String templateId = getStr(obj, "template-id");
            String host = getStr(obj, "host");
            String matchedAt = getStr(obj, "matched-at");
            String matcherName = getStr(obj, "matcher-name");
            String extractedResults = getStr(obj, "extracted-results");
            String curl = getStr(obj, "curl-command");

            // Info block
            JsonObject info = obj.has("info") ? obj.getAsJsonObject("info") : new JsonObject();
            String name = getStr(info, "name");
            String description = getStr(info, "description");
            String severityStr = getStr(info, "severity");
            String reference = "";
            if (info.has("reference") && info.get("reference").isJsonArray()) {
                StringBuilder refs = new StringBuilder();
                info.getAsJsonArray("reference").forEach(r -> {
                    if (refs.length() > 0) refs.append(", ");
                    refs.append(r.getAsString());
                });
                reference = refs.toString();
            }

            // Tags
            String tags = "";
            if (info.has("tags") && info.get("tags").isJsonArray()) {
                StringBuilder tagBuilder = new StringBuilder();
                info.getAsJsonArray("tags").forEach(t -> {
                    if (tagBuilder.length() > 0) tagBuilder.append(", ");
                    tagBuilder.append(t.getAsString());
                });
                tags = tagBuilder.toString();
            } else if (info.has("tags") && info.get("tags").isJsonPrimitive()) {
                tags = info.get("tags").getAsString();
            }

            return new NucleiFinding(templateId, name, description, severityStr,
                                     host, matchedAt, matcherName, extractedResults,
                                     reference, tags, curl);
        } catch (Exception e) {
            return null;
        }
    }

    private static String getStr(JsonObject obj, String key) {
        if (obj != null && obj.has(key) && !obj.get(key).isJsonNull()) {
            return obj.get(key).getAsString();
        }
        return "";
    }

    private static String readStream(InputStream is) throws IOException {
        StringBuilder sb = new StringBuilder();
        try (BufferedReader br = new BufferedReader(new InputStreamReader(is, StandardCharsets.UTF_8))) {
            String line;
            while ((line = br.readLine()) != null) sb.append(line).append("\n");
        }
        return sb.toString();
    }

    /**
     * Represents a single finding from Nuclei.
     */
    public static class NucleiFinding {
        public final String templateId;
        public final String name;
        public final String description;
        public final String severity;
        public final String host;
        public final String matchedAt;
        public final String matcherName;
        public final String extractedResults;
        public final String reference;
        public final String tags;
        public final String curlCommand;

        public NucleiFinding(String templateId, String name, String description, String severity,
                             String host, String matchedAt, String matcherName, String extractedResults,
                             String reference, String tags, String curlCommand) {
            this.templateId = templateId;
            this.name = name;
            this.description = description;
            this.severity = severity;
            this.host = host;
            this.matchedAt = matchedAt;
            this.matcherName = matcherName;
            this.extractedResults = extractedResults;
            this.reference = reference;
            this.tags = tags;
            this.curlCommand = curlCommand;
        }

        @Override
        public String toString() {
            return "[" + severity.toUpperCase() + "] " + name + " @ " + matchedAt;
        }
    }
}

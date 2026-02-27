package com.activescann3r.ai;

import com.activescann3r.scanner.ScanCheck.Category;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * AI-powered scan advisor that analyzes an HTTP request and recommends
 * which active scanner check categories are relevant.
 * Returns a set of Category enums for automatic checkbox selection.
 */
public class AiScanAdvisor {

    private static final Pattern JSON_ARRAY_PATTERN = Pattern.compile("\\[([^\\]]+)\\]");

    /**
     * Asks the AI to analyze the request and return relevant scan categories.
     *
     * @param provider   the AI provider (Claude/Codex/Gemini)
     * @param rawRequest the raw HTTP request
     * @return set of recommended Category enums
     */
    public SmartScanResult advise(AiProvider provider, String rawRequest) throws Exception {
        String prompt = buildPrompt(rawRequest);
        String response = provider.sendPrompt(prompt);
        return parseResponse(response);
    }

    private String buildPrompt(String rawRequest) {
        return "You are a penetration testing expert. Analyze this HTTP request and determine which " +
               "vulnerability scan categories are relevant. Consider the HTTP method, URL path, " +
               "parameters, headers, content type, and body.\n\n" +
               "Available categories:\n" +
               "- INJECTION (SQL Injection) — relevant if parameters are used in DB queries\n" +
               "- XSS (Cross-Site Scripting) — relevant if parameters are reflected in HTML responses\n" +
               "- TRAVERSAL (Path Traversal/LFI) — relevant if parameters reference file paths\n" +
               "- RCE (Command Injection) — relevant if parameters might reach OS commands\n" +
               "- SSTI (Server-Side Template Injection) — relevant if parameters are rendered in templates\n" +
               "- SSRF (Server-Side Request Forgery) — relevant if parameters contain URLs or hostnames\n" +
               "- REDIRECT (Open Redirect) — relevant if parameters control redirect destinations\n" +
               "- HEADER (Security Headers) — always relevant (passive check)\n" +
               "- INFO_LEAK (Information Disclosure) — always relevant (passive check)\n\n" +
               "Respond ONLY in this exact JSON format, nothing else:\n" +
               "{\n" +
               "  \"categories\": [\"INJECTION\", \"XSS\", ...],\n" +
               "  \"reasoning\": \"Brief explanation of why these categories were selected\",\n" +
               "  \"priority_params\": [\"param1\", \"param2\"],\n" +
               "  \"risk_level\": \"high|medium|low\"\n" +
               "}\n\n" +
               "HTTP Request:\n" + truncate(rawRequest, 2500);
    }

    /**
     * Parses the AI response and extracts categories + metadata.
     * Tolerant of malformed JSON — falls back to keyword matching.
     */
    SmartScanResult parseResponse(String response) {
        Set<Category> categories = new LinkedHashSet<>();
        String reasoning = "";
        List<String> priorityParams = new ArrayList<>();
        String riskLevel = "medium";

        // Try to extract categories from JSON array
        Matcher catMatcher = Pattern.compile("\"categories\"\\s*:\\s*\\[([^\\]]+)\\]").matcher(response);
        if (catMatcher.find()) {
            String catStr = catMatcher.group(1);
            for (Category cat : Category.values()) {
                if (catStr.toUpperCase().contains(cat.name())) {
                    categories.add(cat);
                }
            }
        }

        // Fallback: keyword matching if no JSON categories found
        if (categories.isEmpty()) {
            String upper = response.toUpperCase();
            for (Category cat : Category.values()) {
                if (upper.contains(cat.name())) {
                    categories.add(cat);
                }
            }
        }

        // Always include passive checks
        categories.add(Category.HEADER);
        categories.add(Category.INFO_LEAK);

        // Extract reasoning
        Matcher reasonMatcher = Pattern.compile("\"reasoning\"\\s*:\\s*\"([^\"]+)\"").matcher(response);
        if (reasonMatcher.find()) {
            reasoning = reasonMatcher.group(1);
        }

        // Extract priority params
        Matcher paramMatcher = Pattern.compile("\"priority_params\"\\s*:\\s*\\[([^\\]]+)\\]").matcher(response);
        if (paramMatcher.find()) {
            String paramStr = paramMatcher.group(1);
            Matcher p = Pattern.compile("\"([^\"]+)\"").matcher(paramStr);
            while (p.find()) {
                priorityParams.add(p.group(1));
            }
        }

        // Extract risk level
        Matcher riskMatcher = Pattern.compile("\"risk_level\"\\s*:\\s*\"(high|medium|low)\"").matcher(response);
        if (riskMatcher.find()) {
            riskLevel = riskMatcher.group(1);
        }

        // If still empty, default to common checks
        if (categories.size() <= 2) { // only HEADER + INFO_LEAK
            categories.add(Category.INJECTION);
            categories.add(Category.XSS);
        }

        return new SmartScanResult(categories, reasoning, priorityParams, riskLevel);
    }

    private String truncate(String text, int maxLen) {
        if (text == null) return "";
        if (text.length() <= maxLen) return text;
        return text.substring(0, maxLen) + "\n... [truncated]";
    }

    /**
     * Result of the AI scan analysis.
     */
    public static class SmartScanResult {
        private final Set<Category> categories;
        private final String reasoning;
        private final List<String> priorityParams;
        private final String riskLevel;

        public SmartScanResult(Set<Category> categories, String reasoning,
                               List<String> priorityParams, String riskLevel) {
            this.categories = categories;
            this.reasoning = reasoning;
            this.priorityParams = priorityParams;
            this.riskLevel = riskLevel;
        }

        public Set<Category> getCategories() { return categories; }
        public String getReasoning() { return reasoning; }
        public List<String> getPriorityParams() { return priorityParams; }
        public String getRiskLevel() { return riskLevel; }

        /** Human-readable summary for the status label. */
        public String toSummary() {
            StringBuilder sb = new StringBuilder();
            sb.append("AI selected ").append(categories.size()).append(" categories");
            if (!riskLevel.isEmpty()) {
                sb.append(" | Risk: ").append(riskLevel.toUpperCase());
            }
            if (!priorityParams.isEmpty()) {
                sb.append(" | Focus: ").append(String.join(", ", priorityParams));
            }
            return sb.toString();
        }
    }
}

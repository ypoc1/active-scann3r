package com.activescann3r.util;

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.List;

/**
 * Randomizes HTTP requests to evade WAF/IPS detection.
 * Supports User-Agent rotation, header randomization, and delay jitter.
 */
public class RequestRandomizer {
    
    private static final SecureRandom RANDOM = new SecureRandom();
    
    private static final List<String> USER_AGENTS = Arrays.asList(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:123.0) Gecko/20100101 Firefox/123.0",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.3.1 Safari/605.1.15",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36 Edg/122.0.0.0",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
        "Mozilla/5.0 (X11; Linux x86_64; rv:123.0) Gecko/20100101 Firefox/123.0",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:122.0) Gecko/20100101 Firefox/122.0",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:123.0) Gecko/20100101 Firefox/123.0",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:123.0) Gecko/20100101 Firefox/123.0",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 17_3_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.3.1 Mobile/15E148 Safari/604.1",
        "Mozilla/5.0 (iPad; CPU OS 17_3_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.3 Mobile/15E148 Safari/604.1",
        "Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.6261.64 Mobile Safari/537.36",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36 OPR/108.0.0.0",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36 Vivaldi/6.5",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36 Brave/122",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36 Brave/122"
    );
    
    private static final String[] ACCEPT_LANGUAGES = {
        "en-US,en;q=0.9",
        "en-GB,en;q=0.9",
        "de-DE,de;q=0.9,en;q=0.8",
        "fr-FR,fr;q=0.9,en;q=0.8",
        "es-ES,es;q=0.9,en;q=0.8",
        "en-US,en;q=0.9,de;q=0.7",
        "en-US,en;q=0.8,fr;q=0.5",
        "ja-JP,ja;q=0.9,en;q=0.8",
        "zh-CN,zh;q=0.9,en;q=0.8",
        "pt-BR,pt;q=0.9,en;q=0.8"
    };
    
    private static final String[] CACHE_CONTROLS = {
        "no-cache", "max-age=0", "no-store", "max-age=0, no-cache"
    };
    
    private RequestRandomizer() {}
    
    /** Returns a random User-Agent string. */
    public static String randomUserAgent() {
        return USER_AGENTS.get(RANDOM.nextInt(USER_AGENTS.size()));
    }
    
    /** Calculates delay with jitter: baseDelay ± jitterMs (random). */
    public static long calculateDelay(long baseDelayMs, long jitterMs) {
        if (baseDelayMs <= 0) return 0;
        if (jitterMs <= 0) return baseDelayMs;
        long min = Math.max(0, baseDelayMs - jitterMs);
        long max = baseDelayMs + jitterMs;
        return min + (long)(RANDOM.nextDouble() * (max - min));
    }
    
    /** Generates a random private IP for X-Forwarded-For. */
    public static String randomPrivateIp() {
        return "10." + RANDOM.nextInt(256) + "." + RANDOM.nextInt(256) + "." + (RANDOM.nextInt(254) + 1);
    }
    
    /**
     * Randomizes the raw HTTP request.
     * @param rawRequest the raw HTTP request string
     * @param rotateUserAgent replace User-Agent header with random one
     * @param randomizeHeaders add/rotate Accept-Language, X-Forwarded-For, etc.
     * @return modified request
     */
    public static String randomize(String rawRequest, boolean rotateUserAgent, boolean randomizeHeaders) {
        String result = rawRequest;
        
        if (rotateUserAgent) {
            result = replaceOrAddHeader(result, "User-Agent", randomUserAgent());
        }
        
        if (randomizeHeaders) {
            result = replaceOrAddHeader(result, "Accept-Language", ACCEPT_LANGUAGES[RANDOM.nextInt(ACCEPT_LANGUAGES.length)]);
            // 50% chance to add X-Forwarded-For
            if (RANDOM.nextBoolean()) {
                result = replaceOrAddHeader(result, "X-Forwarded-For", randomPrivateIp());
            }
            // 30% chance to add Cache-Control
            if (RANDOM.nextInt(10) < 3) {
                result = replaceOrAddHeader(result, "Cache-Control", CACHE_CONTROLS[RANDOM.nextInt(CACHE_CONTROLS.length)]);
            }
        }
        
        return result;
    }
    
    /**
     * Replaces an existing header or adds it before the body separator.
     */
    private static String replaceOrAddHeader(String rawRequest, String headerName, String value) {
        // Try to find and replace existing header (case-insensitive)
        String headerLine = headerName + ": " + value;
        java.util.regex.Pattern pattern = java.util.regex.Pattern.compile(
            "^" + java.util.regex.Pattern.quote(headerName) + ":\\s*.*$",
            java.util.regex.Pattern.MULTILINE | java.util.regex.Pattern.CASE_INSENSITIVE);
        java.util.regex.Matcher matcher = pattern.matcher(rawRequest);
        if (matcher.find()) {
            return matcher.replaceFirst(headerLine);
        }
        
        // Add before body separator
        String crlfCrlf = "\r\n\r\n";
        int bodySep = rawRequest.indexOf(crlfCrlf);
        if (bodySep >= 0) {
            return rawRequest.substring(0, bodySep) + "\r\n" + headerLine + rawRequest.substring(bodySep);
        }
        String lfLf = "\n\n";
        bodySep = rawRequest.indexOf(lfLf);
        if (bodySep >= 0) {
            return rawRequest.substring(0, bodySep) + "\n" + headerLine + rawRequest.substring(bodySep);
        }
        // No body separator, just append
        return rawRequest + "\r\n" + headerLine;
    }
}

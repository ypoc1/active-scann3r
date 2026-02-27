package com.activescann3r.util;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Static utility methods for parsing and manipulating raw HTTP requests.
 */
public final class HttpUtils {

    private static final String MARKER = "\u00a7"; // §
    private static final Pattern HOST_HEADER = Pattern.compile(
        "^Host:\\s*(.+?)\\s*$", Pattern.MULTILINE | Pattern.CASE_INSENSITIVE);
    private static final Pattern CONTENT_LENGTH_HEADER = Pattern.compile(
        "^Content-Length:\\s*\\d+\\s*$", Pattern.MULTILINE | Pattern.CASE_INSENSITIVE);
    private static final String CRLF = "\r\n";

    private HttpUtils() {
        // Utility class — no instantiation
    }

    /**
     * Extracts the Host header value from a raw HTTP request.
     * Returns just the hostname (strips port if present).
     *
     * @param rawRequest the raw HTTP request string
     * @return the host value, or "localhost" if not found
     */
    public static String parseHost(String rawRequest) {
        Matcher m = HOST_HEADER.matcher(rawRequest);
        if (m.find()) {
            String hostValue = m.group(1).trim();
            // Strip port suffix if present (e.g. "example.com:8443")
            int colonIdx = hostValue.lastIndexOf(':');
            if (colonIdx > 0 && colonIdx < hostValue.length() - 1) {
                // Check it's actually a port (all digits after colon)
                String afterColon = hostValue.substring(colonIdx + 1);
                if (afterColon.matches("\\d+")) {
                    return hostValue.substring(0, colonIdx);
                }
            }
            return hostValue;
        }
        return "localhost";
    }

    /**
     * Extracts the port from a raw HTTP request.
     * Checks the Host header for an explicit port, then falls back to
     * protocol defaults (443 for HTTPS, 80 for HTTP).
     *
     * @param rawRequest the raw HTTP request string
     * @return the port number
     */
    public static int parsePort(String rawRequest) {
        Matcher m = HOST_HEADER.matcher(rawRequest);
        if (m.find()) {
            String hostValue = m.group(1).trim();
            int colonIdx = hostValue.lastIndexOf(':');
            if (colonIdx > 0 && colonIdx < hostValue.length() - 1) {
                String afterColon = hostValue.substring(colonIdx + 1);
                if (afterColon.matches("\\d+")) {
                    try {
                        return Integer.parseInt(afterColon);
                    } catch (NumberFormatException ignored) {
                        // Fall through to default
                    }
                }
            }
        }
        // Default based on protocol
        return isHttps(rawRequest) ? 443 : 80;
    }

    /**
     * Determines whether the request uses HTTPS.
     * Checks the request line for an absolute URL starting with https://,
     * and defaults to true if no explicit scheme is found (Burp convention).
     *
     * @param rawRequest the raw HTTP request string
     * @return true if HTTPS should be used
     */
    public static boolean isHttps(String rawRequest) {
        // Check the request line for an absolute URL
        String firstLine = rawRequest.split("\\r?\\n", 2)[0];
        if (firstLine.contains("http://")) {
            return false;
        }
        if (firstLine.contains("https://")) {
            return true;
        }
        // Default to HTTPS (Burp convention for intercepted traffic)
        return true;
    }

    /**
     * URL-encodes a string using UTF-8.
     * Spaces are encoded as %20 (not +).
     *
     * @param value the string to encode
     * @return the URL-encoded string
     */
    public static String urlEncode(String value) {
        if (value == null) return "";
        return URLEncoder.encode(value, StandardCharsets.UTF_8)
            .replace("+", "%20");
    }

    /**
     * Recalculates and updates the Content-Length header to match the actual
     * body length. If there is no body, removes the header. If the header
     * is missing but a body exists, adds it.
     *
     * @param rawRequest the raw HTTP request string
     * @return the request with a corrected Content-Length header
     */
    public static String updateContentLength(String rawRequest) {
        // Split headers and body
        int bodySep = rawRequest.indexOf(CRLF + CRLF);
        if (bodySep == -1) {
            // Try LF-only separator
            bodySep = rawRequest.indexOf("\n\n");
            if (bodySep == -1) {
                // No body separator found — no body
                return rawRequest;
            }
            String headers = rawRequest.substring(0, bodySep);
            String body = rawRequest.substring(bodySep + 2);
            int bodyLen = body.getBytes(StandardCharsets.UTF_8).length;
            headers = setContentLength(headers, bodyLen);
            return headers + "\n\n" + body;
        }

        String headers = rawRequest.substring(0, bodySep);
        String body = rawRequest.substring(bodySep + 4); // skip \r\n\r\n

        int bodyLen = body.getBytes(StandardCharsets.UTF_8).length;
        headers = setContentLength(headers, bodyLen);
        return headers + CRLF + CRLF + body;
    }

    /**
     * Sets or replaces the Content-Length header in the headers section.
     */
    private static String setContentLength(String headers, int length) {
        Matcher m = CONTENT_LENGTH_HEADER.matcher(headers);
        if (m.find()) {
            if (length == 0) {
                // Remove the header if body is empty
                return m.replaceFirst("Content-Length: 0");
            }
            return m.replaceFirst("Content-Length: " + length);
        } else if (length > 0) {
            // Add the header before the end
            return headers + CRLF + "Content-Length: " + length;
        }
        return headers;
    }

    /**
     * Parses URL query parameters from a request line or full URL.
     *
     * @param url the URL or request line (e.g. "GET /path?a=1&b=2 HTTP/1.1")
     * @return a map of parameter names to values (preserves order)
     */
    public static Map<String, String> parseQueryParams(String url) {
        Map<String, String> params = new LinkedHashMap<>();
        // Extract the path+query from a request line if needed
        String target = url;
        if (target.startsWith("GET ") || target.startsWith("POST ") ||
            target.startsWith("PUT ") || target.startsWith("DELETE ") ||
            target.startsWith("PATCH ") || target.startsWith("HEAD ") ||
            target.startsWith("OPTIONS ")) {
            String[] parts = target.split("\\s+", 3);
            if (parts.length >= 2) {
                target = parts[1];
            }
        }
        int qIdx = target.indexOf('?');
        if (qIdx == -1 || qIdx == target.length() - 1) {
            return params;
        }
        String query = target.substring(qIdx + 1);
        // Remove fragment if present
        int hashIdx = query.indexOf('#');
        if (hashIdx >= 0) {
            query = query.substring(0, hashIdx);
        }

        for (String pair : query.split("&")) {
            int eqIdx = pair.indexOf('=');
            if (eqIdx >= 0) {
                String name = pair.substring(0, eqIdx);
                String value = pair.substring(eqIdx + 1);
                params.put(name, value);
            } else if (!pair.isEmpty()) {
                params.put(pair, "");
            }
        }
        return params;
    }

    /**
     * Parses POST form body parameters (application/x-www-form-urlencoded).
     *
     * @param body the request body string
     * @return a list of "name=value" pairs
     */
    public static List<String> parsePostParams(String body) {
        List<String> params = new ArrayList<>();
        if (body == null || body.trim().isEmpty()) {
            return params;
        }
        for (String pair : body.split("&")) {
            if (!pair.isEmpty()) {
                params.add(pair);
            }
        }
        return params;
    }

    /**
     * Finds parameter values in the raw request that are suitable for
     * auto-marking with § delimiters. Identifies both GET query parameter
     * values and POST body parameter values.
     *
     * @param rawRequest the raw HTTP request string
     * @return a list of int[2] arrays, each containing {startIndex, endIndex}
     *         of the parameter value in the raw request string
     */
    public static List<int[]> findAutoPositions(String rawRequest) {
        List<int[]> positions = new ArrayList<>();

        // Strip any existing markers for analysis
        String clean = rawRequest.replace(MARKER, "");

        // --- GET query parameters ---
        String firstLine = clean.split("\\r?\\n", 2)[0];
        int qIdx = firstLine.indexOf('?');
        if (qIdx >= 0) {
            int httpIdx = firstLine.indexOf(" HTTP/");
            String querySection;
            int queryStartInRequest;
            if (httpIdx > qIdx) {
                querySection = firstLine.substring(qIdx + 1, httpIdx);
                queryStartInRequest = qIdx + 1;
            } else {
                querySection = firstLine.substring(qIdx + 1);
                queryStartInRequest = qIdx + 1;
            }
            findParamValuePositions(clean, querySection, queryStartInRequest, positions);
        }

        // --- POST body parameters ---
        int bodySep = clean.indexOf(CRLF + CRLF);
        int bodyStart;
        if (bodySep >= 0) {
            bodyStart = bodySep + 4;
        } else {
            bodySep = clean.indexOf("\n\n");
            if (bodySep >= 0) {
                bodyStart = bodySep + 2;
            } else {
                return positions;
            }
        }
        if (bodyStart < clean.length()) {
            String body = clean.substring(bodyStart);
            // Only process if it looks like URL-encoded form data (no { or < at start)
            String trimmedBody = body.trim();
            if (!trimmedBody.isEmpty() && !trimmedBody.startsWith("{") &&
                !trimmedBody.startsWith("<") && !trimmedBody.startsWith("[")) {
                findParamValuePositions(clean, body, bodyStart, positions);
            }
        }

        return positions;
    }

    /**
     * Helper: finds parameter value positions within a "key=value&key2=value2" section
     * of the request, given the section's offset in the full request string.
     */
    private static void findParamValuePositions(String fullRequest, String paramSection,
                                                int sectionOffset, List<int[]> positions) {
        int searchFrom = 0;
        for (String pair : paramSection.split("&")) {
            int eqIdx = pair.indexOf('=');
            if (eqIdx >= 0 && eqIdx < pair.length() - 1) {
                String value = pair.substring(eqIdx + 1);
                // Find this pair in the section, starting from searchFrom to handle duplicates
                int pairStart = paramSection.indexOf(pair, searchFrom);
                if (pairStart >= 0) {
                    int valueStart = sectionOffset + pairStart + eqIdx + 1;
                    int valueEnd = valueStart + value.length();
                    positions.add(new int[]{valueStart, valueEnd});
                    searchFrom = pairStart + pair.length();
                }
            } else if (eqIdx >= 0) {
                // key= with empty value — mark the position right after =
                int pairStart = paramSection.indexOf(pair, searchFrom);
                if (pairStart >= 0) {
                    int valuePos = sectionOffset + pairStart + eqIdx + 1;
                    positions.add(new int[]{valuePos, valuePos});
                    searchFrom = pairStart + pair.length();
                }
            }
        }
    }

    /**
     * Wraps the text between selStart and selEnd with § markers.
     *
     * @param rawRequest the raw HTTP request string
     * @param selStart   start index of the selection (inclusive)
     * @param selEnd     end index of the selection (exclusive)
     * @return the request string with § markers around the selected text
     */
    public static String addMarkers(String rawRequest, int selStart, int selEnd) {
        if (selStart < 0 || selEnd < selStart || selEnd > rawRequest.length()) {
            return rawRequest;
        }
        return rawRequest.substring(0, selStart) +
               MARKER +
               rawRequest.substring(selStart, selEnd) +
               MARKER +
               rawRequest.substring(selEnd);
    }

    /**
     * Removes all § markers from the request.
     *
     * @param rawRequest the raw HTTP request string potentially containing § markers
     * @return the request string with all § characters removed
     */
    public static String clearMarkers(String rawRequest) {
        return rawRequest.replace(MARKER, "");
    }

    /**
     * Auto-marks all parameter values in the request with § delimiters.
     * Identifies GET query parameters and POST body form parameters.
     *
     * @param rawRequest the raw HTTP request string
     * @return the request string with all parameter values wrapped in § markers
     */
    public static String autoMark(String rawRequest) {
        // First clear any existing markers
        String clean = clearMarkers(rawRequest);

        List<int[]> positions = findAutoPositions(clean);
        if (positions.isEmpty()) {
            return clean;
        }

        // Sort positions by start index descending so insertions don't shift indices
        positions.sort((a, b) -> Integer.compare(b[0], a[0]));

        StringBuilder sb = new StringBuilder(clean);
        for (int[] pos : positions) {
            sb.insert(pos[1], MARKER);
            sb.insert(pos[0], MARKER);
        }
        return sb.toString();
    }
}

package com.activescann3r.ai;

/**
 * Common interface for AI CLI providers (Claude Code, Codex, Gemini).
 * Each provider invokes an external CLI tool via ProcessBuilder.
 */
public interface AiProvider {

    /**
     * Sends a prompt to the AI CLI and returns the response text.
     *
     * @param prompt the prompt string to send
     * @return the AI-generated response
     * @throws Exception if the CLI invocation fails or times out
     */
    String sendPrompt(String prompt) throws Exception;

    /**
     * Returns the human-readable name of this provider (e.g. "Claude Code").
     */
    String getName();

    /**
     * Checks whether the CLI tool is installed and reachable.
     *
     * @return true if the CLI responds to a version check with exit code 0
     */
    boolean isAvailable();
}

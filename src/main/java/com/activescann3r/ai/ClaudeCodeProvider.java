package com.activescann3r.ai;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/**
 * AiProvider implementation that invokes the Claude Code CLI via ProcessBuilder.
 * <p>
 * Command: {@code claude -p "prompt" --model <model>}
 * <p>
 * All CLI invocations run through a login shell so that the user's full PATH
 * (including Node.js, homebrew, nvm, volta, etc.) is available — Burp's own
 * Java process typically inherits only a minimal environment.
 */
public class ClaudeCodeProvider implements AiProvider {

    private final String cliPath;
    private final String model;
    private final int timeoutSeconds;

    public ClaudeCodeProvider(String cliPath, String model, int timeoutSeconds) {
        this.cliPath = cliPath;
        this.model = (model != null && !model.isBlank()) ? model.trim() : null;
        this.timeoutSeconds = timeoutSeconds;
    }

    @Override
    public String sendPrompt(String prompt) throws Exception {
        // Pass prompt via stdin (--stdin-prompt or -p -) to avoid leaking it
        // into shell history (~/.zsh_history) and process listings (ps aux).
        StringBuilder cmd = new StringBuilder();
        cmd.append(shellEscape(cliPath));
        cmd.append(" -p -"); // read prompt from stdin
        if (model != null) {
            cmd.append(" --model ").append(shellEscape(model));
        }

        String output = runViaShellWithStdin(cmd.toString(), prompt, timeoutSeconds);
        return output;
    }

    @Override
    public String getName() {
        return "Claude Code";
    }

    @Override
    public boolean isAvailable() {
        try {
            String cmd = shellEscape(cliPath) + " --version";
            runViaShell(cmd, 10);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    // ------------------------------------------------------------------
    // Static helpers shared by all providers
    // ------------------------------------------------------------------

    /**
     * Runs a command string through a login shell so the user's full PATH is
     * available. This solves the problem where Burp's Java process has a
     * minimal environment that lacks Node.js, homebrew paths, etc.
     * <p>
     * Shell history recording is disabled (HISTFILE=/dev/null) to prevent
     * sensitive commands from being written to ~/.zsh_history or ~/.bash_history.
     *
     * @return the command's stdout
     * @throws Exception on timeout or non-zero exit code
     */
    public static String runViaShell(String command, int timeoutSeconds) throws Exception {
        return runViaShellWithStdin(command, null, timeoutSeconds);
    }

    /**
     * Runs a command through a login shell, optionally piping stdinData to the
     * process's stdin. This is the preferred way to pass sensitive data (like AI
     * prompts) because stdin contents do NOT appear in shell history or process
     * listings (ps aux), unlike command-line arguments.
     *
     * @param command        the shell command to execute
     * @param stdinData      data to write to stdin (null if not needed)
     * @param timeoutSeconds maximum execution time
     * @return the command's stdout
     * @throws Exception on timeout or non-zero exit code
     */
    public static String runViaShellWithStdin(String command, String stdinData, int timeoutSeconds) throws Exception {
        String os = System.getProperty("os.name", "").toLowerCase();

        // Disable shell history to prevent leaking commands to disk
        String safeCommand = "unset HISTFILE; " + command;

        ProcessBuilder pb;
        if (os.contains("win")) {
            pb = new ProcessBuilder("cmd.exe", "/c", command);
        } else {
            String shell = System.getenv("SHELL");
            if (shell == null || shell.isEmpty()) {
                shell = "/bin/zsh"; // macOS default
            }
            pb = new ProcessBuilder(shell, "-l", "-c", safeCommand);
        }
        pb.redirectErrorStream(true);

        // Ensure HOME is set (some CLIs need it)
        Map<String, String> env = pb.environment();
        if (!env.containsKey("HOME")) {
            env.put("HOME", System.getProperty("user.home", ""));
        }
        // Prevent history file creation via environment
        env.put("HISTFILE", "/dev/null");
        env.put("HISTSIZE", "0");

        Process process = pb.start();

        // Write stdin data if provided (e.g., AI prompts)
        if (stdinData != null) {
            try (OutputStream stdin = process.getOutputStream()) {
                stdin.write(stdinData.getBytes(StandardCharsets.UTF_8));
                stdin.flush();
            }
        }

        StringBuilder output = new StringBuilder();
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (output.length() > 0) {
                    output.append('\n');
                }
                output.append(line);
            }
        }

        boolean finished = process.waitFor(timeoutSeconds, TimeUnit.SECONDS);
        if (!finished) {
            process.destroyForcibly();
            throw new Exception("CLI timed out after " + timeoutSeconds + " seconds");
        }

        int exitCode = process.exitValue();
        if (exitCode != 0) {
            throw new Exception("CLI exited with code " + exitCode + ": " + output);
        }

        return output.toString();
    }

    /**
     * Escapes a string for safe use in a shell command.
     * Wraps in single quotes and escapes any embedded single quotes.
     */
    public static String shellEscape(String s) {
        if (s == null || s.isEmpty()) return "''";
        return "'" + s.replace("'", "'\\''") + "'";
    }

    // ------------------------------------------------------------------
    // Auto-detection
    // ------------------------------------------------------------------

    public static String findCliPath() {
        String found = findBinaryInPath("claude");
        if (found != null) return found;

        String home = System.getProperty("user.home", "");
        String[] candidates = {
            "/usr/local/bin/claude",
            "/opt/homebrew/bin/claude",
            home + "/.npm-global/bin/claude",
            home + "/.local/bin/claude",
            home + "/.nvm/versions/node/default/bin/claude",
            home + "/.volta/bin/claude",
            home + "/.bun/bin/claude",
        };
        for (String path : candidates) {
            java.io.File f = new java.io.File(path);
            if (f.exists() && f.canExecute()) {
                return path;
            }
        }
        return null;
    }

    public static String findBinaryInPath(String binary) {
        String os = System.getProperty("os.name", "").toLowerCase();
        try {
            ProcessBuilder pb;
            if (os.contains("win")) {
                pb = new ProcessBuilder("where", binary);
            } else {
                String shell = System.getenv("SHELL");
                if (shell == null || shell.isEmpty()) shell = "/bin/zsh";
                pb = new ProcessBuilder(shell, "-l", "-c", "which " + binary);
            }
            pb.redirectErrorStream(true);
            Process process = pb.start();

            StringBuilder output = new StringBuilder();
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    String trimmed = line.trim();
                    if (output.length() == 0 && !trimmed.isEmpty() && trimmed.startsWith("/")) {
                        output.append(trimmed);
                    }
                }
            }

            boolean finished = process.waitFor(5, TimeUnit.SECONDS);
            if (finished && process.exitValue() == 0 && output.length() > 0) {
                return output.toString();
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    public String getCliPath() { return cliPath; }
    public String getModel() { return model; }
    public int getTimeoutSeconds() { return timeoutSeconds; }
}

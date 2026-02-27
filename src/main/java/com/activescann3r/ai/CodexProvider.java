package com.activescann3r.ai;

/**
 * AiProvider implementation that invokes the OpenAI Codex CLI via a login shell.
 * <p>
 * Command: {@code codex -q "prompt"} (quiet mode — outputs only the response)
 */
public class CodexProvider implements AiProvider {

    private final String cliPath;
    private final String model;
    private final int timeoutSeconds;

    public CodexProvider(String cliPath, String model, int timeoutSeconds) {
        this.cliPath = cliPath;
        this.model = (model != null && !model.isBlank()) ? model.trim() : null;
        this.timeoutSeconds = timeoutSeconds;
    }

    @Override
    public String sendPrompt(String prompt) throws Exception {
        // Pass prompt via stdin to avoid shell history and process listing exposure
        StringBuilder cmd = new StringBuilder();
        cmd.append(ClaudeCodeProvider.shellEscape(cliPath));
        cmd.append(" -q -"); // read prompt from stdin
        if (model != null) {
            cmd.append(" --model ").append(ClaudeCodeProvider.shellEscape(model));
        }
        return ClaudeCodeProvider.runViaShellWithStdin(cmd.toString(), prompt, timeoutSeconds);
    }

    @Override
    public String getName() {
        return "Codex (OpenAI)";
    }

    @Override
    public boolean isAvailable() {
        try {
            String cmd = ClaudeCodeProvider.shellEscape(cliPath) + " --version";
            ClaudeCodeProvider.runViaShell(cmd, 10);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    public static String findCliPath() {
        String found = ClaudeCodeProvider.findBinaryInPath("codex");
        if (found != null) return found;

        String home = System.getProperty("user.home", "");
        String[] candidates = {
            "/usr/local/bin/codex",
            "/opt/homebrew/bin/codex",
            home + "/.npm-global/bin/codex",
            home + "/.local/bin/codex",
            home + "/.volta/bin/codex",
            home + "/.bun/bin/codex",
        };
        for (String path : candidates) {
            java.io.File f = new java.io.File(path);
            if (f.exists() && f.canExecute()) {
                return path;
            }
        }
        return null;
    }

    public String getCliPath() { return cliPath; }
    public String getModel() { return model; }
    public int getTimeoutSeconds() { return timeoutSeconds; }
}

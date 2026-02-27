package com.activescann3r.ai;

/**
 * AiProvider implementation that invokes the Gemini CLI via a login shell.
 * <p>
 * Command: {@code gemini -p "prompt"}
 */
public class GeminiCliProvider implements AiProvider {

    private final String cliPath;
    private final String model;
    private final int timeoutSeconds;

    public GeminiCliProvider(String cliPath, String model, int timeoutSeconds) {
        this.cliPath = cliPath;
        this.model = (model != null && !model.isBlank()) ? model.trim() : null;
        this.timeoutSeconds = timeoutSeconds;
    }

    @Override
    public String sendPrompt(String prompt) throws Exception {
        // Pass prompt via stdin to avoid shell history and process listing exposure
        StringBuilder cmd = new StringBuilder();
        cmd.append(ClaudeCodeProvider.shellEscape(cliPath));
        cmd.append(" -p -"); // read prompt from stdin
        if (model != null) {
            cmd.append(" --model ").append(ClaudeCodeProvider.shellEscape(model));
        }
        return ClaudeCodeProvider.runViaShellWithStdin(cmd.toString(), prompt, timeoutSeconds);
    }

    @Override
    public String getName() {
        return "Gemini CLI";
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
        String found = ClaudeCodeProvider.findBinaryInPath("gemini");
        if (found != null) return found;

        String home = System.getProperty("user.home", "");
        String[] candidates = {
            "/usr/local/bin/gemini",
            "/opt/homebrew/bin/gemini",
            home + "/.npm-global/bin/gemini",
            home + "/.local/bin/gemini",
            home + "/.volta/bin/gemini",
            home + "/.bun/bin/gemini",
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

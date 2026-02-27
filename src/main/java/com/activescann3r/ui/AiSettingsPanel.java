package com.activescann3r.ui;

import com.activescann3r.ai.AiProvider;
import com.activescann3r.ai.ClaudeCodeProvider;
import com.activescann3r.ai.CodexProvider;
import com.activescann3r.ai.GeminiCliProvider;

import javax.swing.*;
import javax.swing.border.TitledBorder;
import java.awt.*;
import java.util.function.Consumer;

/**
 * Swing panel for configuring the AI provider and invoking AI-assisted
 * features (payload generation, grep suggestions, strategy advice,
 * result analysis, report generation).
 */
public class AiSettingsPanel extends JPanel {

    private static final String PROVIDER_CLAUDE = "Claude Code";
    private static final String PROVIDER_CODEX = "Codex (OpenAI)";
    private static final String PROVIDER_GEMINI = "Gemini CLI";
    private static final String PROVIDER_NONE = "None (disabled)";

    // Configuration controls
    private final JComboBox<String> providerCombo;
    private final JTextField cliPathField;
    private final JTextField modelField;
    private final JSpinner timeoutSpinner;
    private final JLabel statusLabel;
    private final JTextArea outputArea;

    // Action button callbacks (set externally by the host panel)
    private Consumer<String> onGeneratePayloads;
    private Consumer<String> onSuggestGrep;
    private Consumer<String> onAdviseStrategy;
    private Consumer<String> onAnalyzeResults;
    private Consumer<String> onGenerateReport;

    public AiSettingsPanel() {
        setLayout(new BorderLayout(8, 8));
        setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

        // === Top: Provider Configuration ===
        JPanel configPanel = new JPanel(new GridBagLayout());
        configPanel.setBorder(BorderFactory.createTitledBorder(
                BorderFactory.createEtchedBorder(), "AI Provider Configuration",
                TitledBorder.LEFT, TitledBorder.TOP));

        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(4, 4, 4, 4);
        gbc.anchor = GridBagConstraints.WEST;
        gbc.fill = GridBagConstraints.HORIZONTAL;

        // Row 0: Provider
        gbc.gridx = 0; gbc.gridy = 0; gbc.weightx = 0;
        configPanel.add(new JLabel("Provider:"), gbc);

        providerCombo = new JComboBox<>(new String[]{
                PROVIDER_CLAUDE, PROVIDER_CODEX, PROVIDER_GEMINI, PROVIDER_NONE
        });
        gbc.gridx = 1; gbc.weightx = 1.0; gbc.gridwidth = 2;
        configPanel.add(providerCombo, gbc);

        // Row 1: CLI Path
        gbc.gridx = 0; gbc.gridy = 1; gbc.weightx = 0; gbc.gridwidth = 1;
        configPanel.add(new JLabel("CLI Path:"), gbc);

        cliPathField = new JTextField(30);
        gbc.gridx = 1; gbc.weightx = 1.0;
        configPanel.add(cliPathField, gbc);

        JPanel pathButtonsPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        JButton browseButton = new JButton("Browse...");
        JButton autoDetectButton = new JButton("Auto-detect");
        pathButtonsPanel.add(browseButton);
        pathButtonsPanel.add(autoDetectButton);
        gbc.gridx = 2; gbc.weightx = 0;
        configPanel.add(pathButtonsPanel, gbc);

        // Row 2: Model
        gbc.gridx = 0; gbc.gridy = 2; gbc.weightx = 0;
        configPanel.add(new JLabel("Model (optional):"), gbc);

        modelField = new JTextField(20);
        gbc.gridx = 1; gbc.weightx = 1.0; gbc.gridwidth = 2;
        configPanel.add(modelField, gbc);

        // Row 3: Timeout
        gbc.gridx = 0; gbc.gridy = 3; gbc.weightx = 0; gbc.gridwidth = 1;
        configPanel.add(new JLabel("Timeout (seconds):"), gbc);

        timeoutSpinner = new JSpinner(new SpinnerNumberModel(30, 5, 120, 5));
        gbc.gridx = 1; gbc.weightx = 0; gbc.gridwidth = 1;
        gbc.fill = GridBagConstraints.NONE;
        configPanel.add(timeoutSpinner, gbc);

        // Row 4: Test Connection
        JPanel testPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        JButton testButton = new JButton("Test Connection");
        statusLabel = new JLabel(" ");
        testPanel.add(testButton);
        testPanel.add(statusLabel);
        gbc.gridx = 0; gbc.gridy = 4; gbc.gridwidth = 3;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        configPanel.add(testPanel, gbc);

        add(configPanel, BorderLayout.NORTH);

        // === Middle: Action Buttons ===
        JPanel actionsPanel = new JPanel(new GridBagLayout());
        actionsPanel.setBorder(BorderFactory.createTitledBorder(
                BorderFactory.createEtchedBorder(), "AI Actions",
                TitledBorder.LEFT, TitledBorder.TOP));

        GridBagConstraints abc = new GridBagConstraints();
        abc.insets = new Insets(4, 4, 4, 4);
        abc.fill = GridBagConstraints.HORIZONTAL;
        abc.weightx = 1.0;

        JButton generatePayloadsBtn = new JButton("Generate Payloads");
        JButton suggestGrepBtn = new JButton("Suggest Grep Rules");
        JButton adviseStrategyBtn = new JButton("Advise Strategy");
        JButton analyzeResultsBtn = new JButton("Analyze Results");
        JButton generateReportBtn = new JButton("Generate Report");

        abc.gridx = 0; abc.gridy = 0;
        actionsPanel.add(generatePayloadsBtn, abc);
        abc.gridx = 1;
        actionsPanel.add(suggestGrepBtn, abc);
        abc.gridx = 2;
        actionsPanel.add(adviseStrategyBtn, abc);
        abc.gridx = 0; abc.gridy = 1;
        actionsPanel.add(analyzeResultsBtn, abc);
        abc.gridx = 1;
        actionsPanel.add(generateReportBtn, abc);

        JPanel centerPanel = new JPanel(new BorderLayout());
        centerPanel.add(actionsPanel, BorderLayout.NORTH);

        // === Bottom: Output Area ===
        outputArea = new JTextArea(12, 60);
        outputArea.setEditable(false);
        outputArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        outputArea.setLineWrap(true);
        outputArea.setWrapStyleWord(true);

        JScrollPane scrollPane = new JScrollPane(outputArea);
        scrollPane.setBorder(BorderFactory.createTitledBorder(
                BorderFactory.createEtchedBorder(), "AI Output",
                TitledBorder.LEFT, TitledBorder.TOP));
        centerPanel.add(scrollPane, BorderLayout.CENTER);

        add(centerPanel, BorderLayout.CENTER);

        // === Event Handlers ===

        browseButton.addActionListener(e -> {
            JFileChooser chooser = new JFileChooser();
            chooser.setDialogTitle("Select CLI Binary");
            chooser.setFileSelectionMode(JFileChooser.FILES_ONLY);
            if (chooser.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
                cliPathField.setText(chooser.getSelectedFile().getAbsolutePath());
            }
        });

        autoDetectButton.addActionListener(e -> {
            String selected = (String) providerCombo.getSelectedItem();
            String detected = null;
            if (PROVIDER_CLAUDE.equals(selected)) {
                detected = ClaudeCodeProvider.findCliPath();
            } else if (PROVIDER_CODEX.equals(selected)) {
                detected = CodexProvider.findCliPath();
            } else if (PROVIDER_GEMINI.equals(selected)) {
                detected = GeminiCliProvider.findCliPath();
            }
            if (detected != null) {
                cliPathField.setText(detected);
                statusLabel.setText("Auto-detected: " + detected);
                statusLabel.setForeground(new Color(0, 128, 0));
            } else {
                statusLabel.setText("CLI not found in PATH");
                statusLabel.setForeground(Color.RED);
            }
        });

        testButton.addActionListener(e -> {
            AiProvider provider = getConfiguredProvider();
            if (provider == null) {
                statusLabel.setText("No provider configured");
                statusLabel.setForeground(Color.GRAY);
                return;
            }
            statusLabel.setText("Testing...");
            statusLabel.setForeground(Color.DARK_GRAY);

            // Run test in background to avoid blocking EDT
            new SwingWorker<Boolean, Void>() {
                @Override
                protected Boolean doInBackground() {
                    return provider.isAvailable();
                }

                @Override
                protected void done() {
                    try {
                        boolean available = get();
                        if (available) {
                            statusLabel.setText(provider.getName() + " is available");
                            statusLabel.setForeground(new Color(0, 128, 0));
                        } else {
                            statusLabel.setText(provider.getName() + " is NOT available");
                            statusLabel.setForeground(Color.RED);
                        }
                    } catch (Exception ex) {
                        statusLabel.setText("Error: " + ex.getMessage());
                        statusLabel.setForeground(Color.RED);
                    }
                }
            }.execute();
        });

        generatePayloadsBtn.addActionListener(e -> fireCallback(onGeneratePayloads));
        suggestGrepBtn.addActionListener(e -> fireCallback(onSuggestGrep));
        adviseStrategyBtn.addActionListener(e -> fireCallback(onAdviseStrategy));
        analyzeResultsBtn.addActionListener(e -> fireCallback(onAnalyzeResults));
        generateReportBtn.addActionListener(e -> fireCallback(onGenerateReport));

        // Auto-detect CLI path on startup (run in background to not block UI)
        new SwingWorker<String, Void>() {
            @Override
            protected String doInBackground() {
                String selected = (String) providerCombo.getSelectedItem();
                if (PROVIDER_CLAUDE.equals(selected)) {
                    return ClaudeCodeProvider.findCliPath();
                } else if (PROVIDER_CODEX.equals(selected)) {
                    return CodexProvider.findCliPath();
                } else if (PROVIDER_GEMINI.equals(selected)) {
                    return GeminiCliProvider.findCliPath();
                }
                return null;
            }
            @Override
            protected void done() {
                try {
                    String detected = get();
                    if (detected != null && cliPathField.getText().trim().isEmpty()) {
                        cliPathField.setText(detected);
                        statusLabel.setText("Auto-detected: " + detected);
                        statusLabel.setForeground(new Color(0, 128, 0));
                    }
                } catch (Exception ignored) {}
            }
        }.execute();
    }

    /**
     * Returns the currently configured AiProvider based on the UI selections,
     * or null if the provider is disabled or the CLI path is empty.
     */
    public AiProvider getConfiguredProvider() {
        String selected = (String) providerCombo.getSelectedItem();
        if (PROVIDER_NONE.equals(selected)) {
            return null;
        }

        String path = cliPathField.getText().trim();
        if (path.isEmpty()) {
            return null;
        }

        String model = modelField.getText().trim();
        if (model.isEmpty()) {
            model = null;
        }

        int timeout = (int) timeoutSpinner.getValue();

        if (PROVIDER_CLAUDE.equals(selected)) {
            return new ClaudeCodeProvider(path, model, timeout);
        } else if (PROVIDER_CODEX.equals(selected)) {
            return new CodexProvider(path, model, timeout);
        } else if (PROVIDER_GEMINI.equals(selected)) {
            return new GeminiCliProvider(path, model, timeout);
        }

        return null;
    }

    /**
     * Appends text to the output area and scrolls to the bottom.
     */
    public void appendOutput(String text) {
        Runnable action = () -> {
            outputArea.append(text);
            outputArea.append("\n");
            outputArea.setCaretPosition(outputArea.getDocument().getLength());
        };
        if (SwingUtilities.isEventDispatchThread()) {
            action.run();
        } else {
            SwingUtilities.invokeLater(action);
        }
    }

    /**
     * Clears the output area.
     */
    public void clearOutput() {
        Runnable action = () -> outputArea.setText("");
        if (SwingUtilities.isEventDispatchThread()) {
            action.run();
        } else {
            SwingUtilities.invokeLater(action);
        }
    }

    /**
     * Sets the full output area text, replacing any existing content.
     */
    public void setOutput(String text) {
        Runnable action = () -> {
            outputArea.setText(text);
            outputArea.setCaretPosition(0);
        };
        if (SwingUtilities.isEventDispatchThread()) {
            action.run();
        } else {
            SwingUtilities.invokeLater(action);
        }
    }

    // --- Callback setters ---

    public void setOnGeneratePayloads(Consumer<String> callback) {
        this.onGeneratePayloads = callback;
    }

    public void setOnSuggestGrep(Consumer<String> callback) {
        this.onSuggestGrep = callback;
    }

    public void setOnAdviseStrategy(Consumer<String> callback) {
        this.onAdviseStrategy = callback;
    }

    public void setOnAnalyzeResults(Consumer<String> callback) {
        this.onAnalyzeResults = callback;
    }

    public void setOnGenerateReport(Consumer<String> callback) {
        this.onGenerateReport = callback;
    }

    // --- Getters for external configuration persistence ---

    public String getSelectedProvider() {
        return (String) providerCombo.getSelectedItem();
    }

    public void setSelectedProvider(String provider) {
        providerCombo.setSelectedItem(provider);
    }

    public String getCliPath() {
        return cliPathField.getText();
    }

    public void setCliPath(String path) {
        cliPathField.setText(path);
    }

    public String getModel() {
        return modelField.getText();
    }

    public void setModel(String model) {
        modelField.setText(model != null ? model : "");
    }

    public int getTimeout() {
        return (int) timeoutSpinner.getValue();
    }

    public void setTimeout(int seconds) {
        timeoutSpinner.setValue(Math.max(5, Math.min(120, seconds)));
    }

    // --- Internal helpers ---

    private void fireCallback(Consumer<String> callback) {
        String selected = (String) providerCombo.getSelectedItem();
        if (PROVIDER_NONE.equals(selected)) {
            outputArea.setText("[AI is disabled. Select a provider to use AI features.]");
            return;
        }
        if (cliPathField.getText().trim().isEmpty()) {
            outputArea.setText("[CLI path is not set. Configure the path or use Auto-detect.]");
            return;
        }
        if (callback == null) {
            outputArea.setText("[No handler registered for this action.]");
            return;
        }
        try {
            callback.accept(selected);
        } catch (Exception ex) {
            // Show error directly (no invokeLater) so user always sees it
            outputArea.setText("[Error in callback] " + ex.getClass().getSimpleName() + ": " + ex.getMessage());
            ex.printStackTrace(System.err);
        }
    }
}

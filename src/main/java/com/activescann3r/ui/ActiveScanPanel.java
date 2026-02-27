package com.activescann3r.ui;

import com.activescann3r.ai.AiProvider;
import com.activescann3r.ai.AiScanAdvisor;
import com.activescann3r.scanner.*;
import com.activescann3r.scanner.ScanCheck.Category;
import com.activescann3r.scanner.ScanCheck.Severity;

import javax.swing.*;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.util.*;
import java.util.List;
import java.util.function.Supplier;

/**
 * UI panel for the Active Scanner — combines built-in checks + optional Nuclei integration.
 */
public class ActiveScanPanel extends JPanel {

    private final DefaultTableModel findingsModel;
    private final JTable findingsTable;
    private final JTextArea detailArea;
    private final JProgressBar progressBar;
    private final JLabel statusLabel;
    private final JButton startButton;
    private final JButton stopButton;
    private final JSpinner threadSpinner;
    private final JSpinner delaySpinner;
    private final JComboBox<String> modeCombo;

    // Check category checkboxes
    private final JCheckBox chkInjection = new JCheckBox("SQL Injection", true);
    private final JCheckBox chkXss = new JCheckBox("XSS", true);
    private final JCheckBox chkTraversal = new JCheckBox("Path Traversal", true);
    private final JCheckBox chkRce = new JCheckBox("Command Injection", true);
    private final JCheckBox chkSsti = new JCheckBox("SSTI", true);
    private final JCheckBox chkSsrf = new JCheckBox("SSRF", true);
    private final JCheckBox chkRedirect = new JCheckBox("Open Redirect", true);
    private final JCheckBox chkHeaders = new JCheckBox("Security Headers", true);
    private final JCheckBox chkInfoLeak = new JCheckBox("Info Leaks", true);

    // Nuclei
    private final JCheckBox nucleiEnabled = new JCheckBox("Enable Nuclei (if installed)", false);
    private final JTextField nucleiPathField;
    private final JTextField nucleiTemplatesField;
    private final JTextField nucleiSeverityField;
    private final JLabel nucleiStatusLabel;

    private final JButton smartScanButton;
    private final JLabel aiStatusLabel;

    private ActiveScanEngine engine;
    private NucleiProvider nucleiProvider;
    private Supplier<String> requestSupplier;
    private Runnable startCallback;
    private Supplier<AiProvider> aiProviderSupplier;

    private static final String[] COLUMNS = {"Severity", "Check", "Category", "Parameter", "Payload", "Evidence"};

    public ActiveScanPanel() {
        setLayout(new BorderLayout(8, 8));
        setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

        // --- Left: Config ---
        JPanel configPanel = new JPanel();
        configPanel.setLayout(new BoxLayout(configPanel, BoxLayout.Y_AXIS));
        configPanel.setPreferredSize(new Dimension(260, 0));

        // Scan mode
        JPanel modePanel = new JPanel(new FlowLayout(FlowLayout.LEFT));
        modePanel.add(new JLabel("Mode:"));
        modeCombo = new JComboBox<>(new String[]{"Built-in Only", "Nuclei Only", "Both"});
        modePanel.add(modeCombo);
        configPanel.add(modePanel);

        // Check categories
        JPanel checksPanel = new JPanel(new GridLayout(0, 1));
        checksPanel.setBorder(BorderFactory.createTitledBorder("Built-in Checks"));
        checksPanel.add(chkInjection);
        checksPanel.add(chkXss);
        checksPanel.add(chkTraversal);
        checksPanel.add(chkRce);
        checksPanel.add(chkSsti);
        checksPanel.add(chkSsrf);
        checksPanel.add(chkRedirect);
        checksPanel.add(chkHeaders);
        checksPanel.add(chkInfoLeak);

        JButton selectAll = new JButton("Select All");
        selectAll.addActionListener(e -> setAllChecks(true));
        JButton selectNone = new JButton("Select None");
        selectNone.addActionListener(e -> setAllChecks(false));
        JPanel selBtns = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        selBtns.add(selectAll);
        selBtns.add(selectNone);
        checksPanel.add(selBtns);

        // Smart Scan — AI selects relevant checks
        smartScanButton = new JButton("\u26A1 Smart Scan (AI)");
        smartScanButton.setToolTipText("AI analyzes the request and selects only relevant checks, then starts scan");
        smartScanButton.setBackground(new Color(103, 58, 183));
        smartScanButton.setForeground(Color.WHITE);
        smartScanButton.setOpaque(true);
        smartScanButton.addActionListener(e -> runSmartScan());
        JPanel smartBtnPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 2));
        smartBtnPanel.add(smartScanButton);
        checksPanel.add(smartBtnPanel);

        aiStatusLabel = new JLabel(" ");
        aiStatusLabel.setFont(aiStatusLabel.getFont().deriveFont(Font.ITALIC, 10f));
        aiStatusLabel.setForeground(Color.GRAY);
        checksPanel.add(aiStatusLabel);

        configPanel.add(checksPanel);

        // Nuclei config
        JPanel nucleiPanel = new JPanel(new GridBagLayout());
        nucleiPanel.setBorder(BorderFactory.createTitledBorder("Nuclei Integration"));
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(2, 4, 2, 4);
        gbc.fill = GridBagConstraints.HORIZONTAL;

        gbc.gridx = 0; gbc.gridy = 0; gbc.gridwidth = 2;
        nucleiPanel.add(nucleiEnabled, gbc);

        gbc.gridy = 1; gbc.gridwidth = 1; gbc.weightx = 0;
        nucleiPanel.add(new JLabel("Path:"), gbc);
        gbc.gridx = 1; gbc.weightx = 1.0;
        nucleiProvider = new NucleiProvider();
        nucleiPathField = new JTextField(nucleiProvider.getNucleiPath() != null ? nucleiProvider.getNucleiPath() : "", 15);
        nucleiPanel.add(nucleiPathField, gbc);

        gbc.gridx = 0; gbc.gridy = 2; gbc.weightx = 0;
        nucleiPanel.add(new JLabel("Templates:"), gbc);
        gbc.gridx = 1; gbc.weightx = 1.0;
        nucleiTemplatesField = new JTextField("", 15);
        nucleiTemplatesField.setToolTipText("e.g.: cves/, vulnerabilities/, -tags oast (comma-separated)");
        nucleiPanel.add(nucleiTemplatesField, gbc);

        gbc.gridx = 0; gbc.gridy = 3; gbc.weightx = 0;
        nucleiPanel.add(new JLabel("Min severity:"), gbc);
        gbc.gridx = 1; gbc.weightx = 1.0;
        nucleiSeverityField = new JTextField("medium", 15);
        nucleiPanel.add(nucleiSeverityField, gbc);

        gbc.gridx = 0; gbc.gridy = 4; gbc.gridwidth = 2;
        nucleiStatusLabel = new JLabel(nucleiProvider.isAvailable() ? "✓ Nuclei detected" : "✗ Nuclei not found");
        nucleiStatusLabel.setForeground(nucleiProvider.isAvailable() ? new Color(50, 150, 50) : Color.GRAY);
        nucleiPanel.add(nucleiStatusLabel, gbc);

        configPanel.add(nucleiPanel);

        // Threading & delay
        JPanel perfPanel = new JPanel(new GridBagLayout());
        perfPanel.setBorder(BorderFactory.createTitledBorder("Performance"));
        gbc = new GridBagConstraints();
        gbc.insets = new Insets(2, 4, 2, 4);
        gbc.fill = GridBagConstraints.HORIZONTAL;

        gbc.gridx = 0; gbc.gridy = 0; gbc.weightx = 0;
        perfPanel.add(new JLabel("Threads:"), gbc);
        gbc.gridx = 1; gbc.weightx = 1.0;
        threadSpinner = new JSpinner(new SpinnerNumberModel(5, 1, 30, 1));
        perfPanel.add(threadSpinner, gbc);

        gbc.gridx = 0; gbc.gridy = 1; gbc.weightx = 0;
        perfPanel.add(new JLabel("Delay (ms):"), gbc);
        gbc.gridx = 1; gbc.weightx = 1.0;
        delaySpinner = new JSpinner(new SpinnerNumberModel(100, 0, 5000, 50));
        perfPanel.add(delaySpinner, gbc);
        configPanel.add(perfPanel);

        configPanel.add(Box.createVerticalGlue());

        // --- Right: Results ---
        JPanel rightPanel = new JPanel(new BorderLayout(4, 4));

        // Controls
        JPanel controlPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 4));
        startButton = new JButton("Start Scan");
        startButton.setBackground(new Color(244, 67, 54));
        startButton.setForeground(Color.WHITE);
        startButton.setOpaque(true);
        startButton.addActionListener(e -> startScan());
        controlPanel.add(startButton);

        stopButton = new JButton("Stop");
        stopButton.setEnabled(false);
        stopButton.addActionListener(e -> stopScan());
        controlPanel.add(stopButton);

        progressBar = new JProgressBar(0, 100);
        progressBar.setStringPainted(true);
        progressBar.setPreferredSize(new Dimension(200, 22));
        controlPanel.add(progressBar);

        statusLabel = new JLabel("Ready");
        controlPanel.add(statusLabel);

        // Summary labels
        JPanel summaryPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        JButton exportBtn = new JButton("Export Report");
        exportBtn.addActionListener(e -> exportReport());
        summaryPanel.add(exportBtn);

        JPanel topPanel = new JPanel(new BorderLayout());
        topPanel.add(controlPanel, BorderLayout.WEST);
        topPanel.add(summaryPanel, BorderLayout.EAST);
        rightPanel.add(topPanel, BorderLayout.NORTH);

        // Findings table
        findingsModel = new DefaultTableModel(COLUMNS, 0) {
            @Override public boolean isCellEditable(int r, int c) { return false; }
        };
        findingsTable = new JTable(findingsModel);
        findingsTable.setAutoCreateRowSorter(true);
        findingsTable.getColumnModel().getColumn(0).setPreferredWidth(70);
        findingsTable.getColumnModel().getColumn(1).setPreferredWidth(200);
        findingsTable.getColumnModel().getColumn(2).setPreferredWidth(90);
        findingsTable.getColumnModel().getColumn(3).setPreferredWidth(80);
        findingsTable.getColumnModel().getColumn(4).setPreferredWidth(150);
        findingsTable.getColumnModel().getColumn(5).setPreferredWidth(250);

        // Color by severity
        findingsTable.setDefaultRenderer(Object.class, new DefaultTableCellRenderer() {
            @Override
            public Component getTableCellRendererComponent(JTable table, Object value,
                    boolean isSelected, boolean hasFocus, int row, int col) {
                Component c = super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, col);
                if (!isSelected) {
                    int modelRow = table.convertRowIndexToModel(row);
                    String sev = String.valueOf(findingsModel.getValueAt(modelRow, 0)).toLowerCase();
                    switch (sev) {
                        case "critical": c.setBackground(new Color(255, 200, 200)); break;
                        case "high":     c.setBackground(new Color(255, 225, 200)); break;
                        case "medium":   c.setBackground(new Color(255, 245, 200)); break;
                        case "low":      c.setBackground(new Color(220, 235, 255)); break;
                        case "info":     c.setBackground(new Color(230, 230, 230)); break;
                        default:         c.setBackground(table.getBackground());
                    }
                    c.setForeground(Color.BLACK);
                }
                return c;
            }
        });

        // Detail area
        detailArea = new JTextArea(6, 40);
        detailArea.setEditable(false);
        detailArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));

        findingsTable.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) showDetail();
        });

        JSplitPane resultsSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT,
            new JScrollPane(findingsTable), new JScrollPane(detailArea));
        resultsSplit.setResizeWeight(0.65);
        rightPanel.add(resultsSplit, BorderLayout.CENTER);

        // Main split
        JSplitPane mainSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, 
            new JScrollPane(configPanel), rightPanel);
        mainSplit.setResizeWeight(0.22);
        add(mainSplit, BorderLayout.CENTER);
    }

    public void setRequestSupplier(Supplier<String> supplier) { this.requestSupplier = supplier; }
    public void setStartCallback(Runnable cb) { this.startCallback = cb; }
    public void setAiProviderSupplier(Supplier<AiProvider> supplier) { this.aiProviderSupplier = supplier; }

    public void startWithEngine(ActiveScanEngine eng) {
        this.engine = eng;
        doStartScan();
    }

    private void startScan() {
        if (startCallback != null) {
            startCallback.run();
        }
    }

    private void doStartScan() {
        if (requestSupplier == null) return;
        String rawRequest = requestSupplier.get();
        if (rawRequest == null || rawRequest.trim().isEmpty()) {
            JOptionPane.showMessageDialog(this, "No request loaded. Send a request to Fast Intruder first.",
                "Error", JOptionPane.ERROR_MESSAGE);
            return;
        }

        findingsModel.setRowCount(0);
        detailArea.setText("");
        startButton.setEnabled(false);
        stopButton.setEnabled(true);
        statusLabel.setText("Scanning...");

        String mode = (String) modeCombo.getSelectedItem();

        // Built-in scan
        if (!"Nuclei Only".equals(mode) && engine != null) {
            List<ScanCheck> checks = getSelectedChecks();
            engine.setRequestDelayMs((int) delaySpinner.getValue());

            engine.setOnFinding(finding -> SwingUtilities.invokeLater(() -> {
                findingsModel.addRow(new Object[]{
                    finding.getSeverity().name(), finding.getCheckName(), finding.getCategory().name(),
                    finding.getParameter(), truncate(finding.getPayload(), 50), truncate(finding.getEvidence(), 80)
                });
            }));

            engine.setOnProgress(p -> SwingUtilities.invokeLater(() -> {
                int total = p[1] > 0 ? p[1] : 1;
                progressBar.setValue(Math.min(100, p[0] * 100 / total));
                progressBar.setString(p[0] + " / " + p[1]);
            }));

            engine.setOnStatus(s -> SwingUtilities.invokeLater(() -> {
                statusLabel.setText(s);
                if (s.startsWith("Scan complete") || s.startsWith("Error")) {
                    // If also running nuclei, don't re-enable yet
                    if ("Built-in Only".equals(mode)) {
                        startButton.setEnabled(true);
                        stopButton.setEnabled(false);
                    }
                }
            }));

            engine.start(rawRequest, checks, (int) threadSpinner.getValue());
        }

        // Nuclei scan (async)
        if (!"Built-in Only".equals(mode) && nucleiEnabled.isSelected()) {
            String nucleiPath = nucleiPathField.getText().trim();
            if (nucleiPath.isEmpty()) {
                statusLabel.setText("Nuclei path not configured");
                startButton.setEnabled(true);
                stopButton.setEnabled(false);
                return;
            }

            nucleiProvider.setNucleiPath(nucleiPath);
            String host = com.activescann3r.util.HttpUtils.parseHost(rawRequest);
            int port = com.activescann3r.util.HttpUtils.parsePort(rawRequest);
            boolean https = com.activescann3r.util.HttpUtils.isHttps(rawRequest);
            String targetUrl = (https ? "https://" : "http://") + host + 
                (port != 443 && port != 80 ? ":" + port : "");
            // Add path from request line
            String reqLine = rawRequest.split("\\r?\\n", 2)[0];
            String[] parts = reqLine.split("\\s+", 3);
            if (parts.length >= 2) targetUrl += parts[1];

            List<String> templates = new ArrayList<>();
            String tmplStr = nucleiTemplatesField.getText().trim();
            if (!tmplStr.isEmpty()) {
                for (String t : tmplStr.split(",")) {
                    templates.add(t.trim());
                }
            }
            String severity = nucleiSeverityField.getText().trim();

            String finalUrl = targetUrl;
            new Thread(() -> {
                try {
                    List<NucleiProvider.NucleiFinding> findings = nucleiProvider.scan(
                        finalUrl, templates, severity, 300,
                        finding -> SwingUtilities.invokeLater(() -> {
                            findingsModel.addRow(new Object[]{
                                finding.severity.toUpperCase(),
                                finding.name,
                                "NUCLEI",
                                finding.templateId,
                                finding.matchedAt,
                                truncate(finding.description, 80)
                            });
                        }));

                    SwingUtilities.invokeLater(() -> {
                        statusLabel.setText(statusLabel.getText() + " | Nuclei: " + findings.size() + " findings");
                        startButton.setEnabled(true);
                        stopButton.setEnabled(false);
                    });
                } catch (Exception ex) {
                    SwingUtilities.invokeLater(() -> {
                        statusLabel.setText("Nuclei error: " + ex.getMessage());
                        startButton.setEnabled(true);
                        stopButton.setEnabled(false);
                    });
                }
            }, "Nuclei-Thread").start();
        }
    }

    private void stopScan() {
        if (engine != null) engine.stop();
        if (nucleiProvider != null) nucleiProvider.stop();
        startButton.setEnabled(true);
        stopButton.setEnabled(false);
        smartScanButton.setEnabled(true);
        statusLabel.setText("Stopped");
    }

    /**
     * Smart Scan: AI analyzes the request, selects relevant check categories,
     * sets the checkboxes accordingly, and auto-starts the scan.
     */
    private void runSmartScan() {
        if (aiProviderSupplier == null) {
            aiStatusLabel.setText("No AI provider configured — configure in AI tab first");
            aiStatusLabel.setForeground(new Color(200, 50, 50));
            return;
        }
        AiProvider provider = aiProviderSupplier.get();
        if (provider == null) {
            aiStatusLabel.setText("No AI provider configured — configure in AI tab first");
            aiStatusLabel.setForeground(new Color(200, 50, 50));
            return;
        }
        if (requestSupplier == null || requestSupplier.get() == null || requestSupplier.get().trim().isEmpty()) {
            aiStatusLabel.setText("No request loaded");
            aiStatusLabel.setForeground(new Color(200, 50, 50));
            return;
        }

        smartScanButton.setEnabled(false);
        startButton.setEnabled(false);
        aiStatusLabel.setText("AI analyzing request...");
        aiStatusLabel.setForeground(new Color(103, 58, 183));

        String rawRequest = requestSupplier.get();

        new SwingWorker<AiScanAdvisor.SmartScanResult, Void>() {
            @Override
            protected AiScanAdvisor.SmartScanResult doInBackground() throws Exception {
                AiScanAdvisor advisor = new AiScanAdvisor();
                return advisor.advise(provider, rawRequest);
            }

            @Override
            protected void done() {
                try {
                    AiScanAdvisor.SmartScanResult result = get();

                    // Apply AI selection to checkboxes
                    Set<Category> selected = result.getCategories();
                    applyAiSelection(selected);

                    // Show summary
                    aiStatusLabel.setText(result.toSummary());
                    aiStatusLabel.setForeground(new Color(50, 150, 50));

                    // If reasoning available, show in detail area
                    if (!result.getReasoning().isEmpty()) {
                        detailArea.setText("AI Smart Scan Analysis:\n" + result.getReasoning() +
                            "\n\nRisk Level: " + result.getRiskLevel().toUpperCase() +
                            "\nSelected: " + selected +
                            (result.getPriorityParams().isEmpty() ? "" :
                                "\nPriority Params: " + String.join(", ", result.getPriorityParams())) +
                            "\n\nStarting scan...");
                    }

                    // Auto-start the scan
                    smartScanButton.setEnabled(true);
                    startScan();

                } catch (Exception ex) {
                    Throwable cause = ex;
                    while (cause.getCause() != null && cause.getCause() != cause) cause = cause.getCause();
                    aiStatusLabel.setText("AI error: " + (cause.getMessage() != null ? cause.getMessage() : cause.getClass().getSimpleName()));
                    aiStatusLabel.setForeground(new Color(200, 50, 50));
                    smartScanButton.setEnabled(true);
                    startButton.setEnabled(true);
                }
            }
        }.execute();
    }

    /**
     * Sets check category checkboxes based on AI recommendation.
     */
    private void applyAiSelection(Set<Category> categories) {
        chkInjection.setSelected(categories.contains(Category.INJECTION));
        chkXss.setSelected(categories.contains(Category.XSS));
        chkTraversal.setSelected(categories.contains(Category.TRAVERSAL));
        chkRce.setSelected(categories.contains(Category.RCE));
        chkSsti.setSelected(categories.contains(Category.SSTI));
        chkSsrf.setSelected(categories.contains(Category.SSRF));
        chkRedirect.setSelected(categories.contains(Category.REDIRECT));
        chkHeaders.setSelected(categories.contains(Category.HEADER));
        chkInfoLeak.setSelected(categories.contains(Category.INFO_LEAK));
    }

    private List<ScanCheck> getSelectedChecks() {
        List<ScanCheck> checks = new ArrayList<>();
        List<ScanCheck> all = BuiltInChecks.getAll();

        Map<Category, JCheckBox> catMap = new LinkedHashMap<>();
        catMap.put(Category.INJECTION, chkInjection);
        catMap.put(Category.XSS, chkXss);
        catMap.put(Category.TRAVERSAL, chkTraversal);
        catMap.put(Category.RCE, chkRce);
        catMap.put(Category.SSTI, chkSsti);
        catMap.put(Category.SSRF, chkSsrf);
        catMap.put(Category.REDIRECT, chkRedirect);
        catMap.put(Category.HEADER, chkHeaders);
        catMap.put(Category.INFO_LEAK, chkInfoLeak);

        for (ScanCheck check : all) {
            JCheckBox cb = catMap.get(check.getCategory());
            if (cb != null && cb.isSelected()) {
                checks.add(check);
            } else if (cb == null) {
                // MISC category or unknown — include if any check is selected
                checks.add(check);
            }
        }
        return checks;
    }

    private void setAllChecks(boolean selected) {
        chkInjection.setSelected(selected);
        chkXss.setSelected(selected);
        chkTraversal.setSelected(selected);
        chkRce.setSelected(selected);
        chkSsti.setSelected(selected);
        chkSsrf.setSelected(selected);
        chkRedirect.setSelected(selected);
        chkHeaders.setSelected(selected);
        chkInfoLeak.setSelected(selected);
    }

    private void showDetail() {
        int row = findingsTable.getSelectedRow();
        if (row < 0) return;
        int modelRow = findingsTable.convertRowIndexToModel(row);

        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < COLUMNS.length; i++) {
            sb.append(COLUMNS[i]).append(": ").append(findingsModel.getValueAt(modelRow, i)).append("\n");
        }
        detailArea.setText(sb.toString());
        detailArea.setCaretPosition(0);
    }

    private void exportReport() {
        if (findingsModel.getRowCount() == 0) {
            JOptionPane.showMessageDialog(this, "No findings to export.", "Export", JOptionPane.INFORMATION_MESSAGE);
            return;
        }

        StringBuilder md = new StringBuilder();
        md.append("# Active Scan Report\n\n");
        md.append("**Date:** ").append(java.time.LocalDateTime.now()).append("\n");
        md.append("**Findings:** ").append(findingsModel.getRowCount()).append("\n\n");
        md.append("| Severity | Check | Category | Parameter | Payload | Evidence |\n");
        md.append("|----------|-------|----------|-----------|---------|----------|\n");

        for (int i = 0; i < findingsModel.getRowCount(); i++) {
            md.append("| ");
            for (int j = 0; j < COLUMNS.length; j++) {
                Object val = findingsModel.getValueAt(i, j);
                md.append(val != null ? val.toString().replace("|", "\\|") : "").append(" | ");
            }
            md.append("\n");
        }

        // Copy to clipboard
        java.awt.Toolkit.getDefaultToolkit().getSystemClipboard().setContents(
            new java.awt.datatransfer.StringSelection(md.toString()), null);
        JOptionPane.showMessageDialog(this,
            "Markdown report copied to clipboard (" + findingsModel.getRowCount() + " findings).",
            "Export", JOptionPane.INFORMATION_MESSAGE);
    }

    private static String truncate(String s, int max) {
        if (s == null) return "";
        return s.length() <= max ? s : s.substring(0, max - 3) + "...";
    }
}

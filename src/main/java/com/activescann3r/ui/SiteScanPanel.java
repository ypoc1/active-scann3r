package com.activescann3r.ui;

import com.activescann3r.ai.AiProvider;
import com.activescann3r.scanner.ScanResult;
import com.activescann3r.scanner.SiteScanEngine;
import com.activescann3r.scanner.SiteScanEngine.SiteScanEvent;

import javax.swing.*;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.util.List;
import java.util.function.Supplier;

/**
 * Full Site Scan panel — Discovery + AI Smart Scan pipeline.
 * Discovers endpoints via content bruteforce, then runs AI-selected
 * vulnerability checks on each found endpoint.
 */
public class SiteScanPanel extends JPanel {

    // Config
    private final JTextField hostField;
    private final JSpinner portSpinner;
    private final JCheckBox httpsCheck;
    private final JTextField basePathField;
    private final JSpinner discoveryThreadsSpinner;
    private final JSpinner scanThreadsSpinner;
    private final JSpinner delaySpinner;
    private final JCheckBox aiSelectionCheck;

    // Controls
    private final JButton startButton;
    private final JButton stopButton;
    private final JProgressBar progressBar;
    private final JLabel statusLabel;
    private final JLabel phaseLabel;

    // Endpoints table (left)
    private final DefaultTableModel endpointsModel;
    private final JTable endpointsTable;

    // Findings table (right)
    private final DefaultTableModel findingsModel;
    private final JTable findingsTable;

    // Detail
    private final JTextArea detailArea;

    // Engine
    private SiteScanEngine engine;
    private Supplier<AiProvider> aiProviderSupplier;
    private Runnable startCallback;

    private static final String[] EP_COLUMNS = {"Path", "Status", "Phase", "Checks", "Findings"};
    private static final String[] FIND_COLUMNS = {"Severity", "Endpoint", "Check", "Category", "Parameter", "Evidence"};

    public SiteScanPanel() {
        setLayout(new BorderLayout(4, 4));
        setBorder(BorderFactory.createEmptyBorder(6, 6, 6, 6));

        // --- Top: Config + Controls ---
        JPanel topPanel = new JPanel(new BorderLayout(8, 4));

        // Config panel
        JPanel configPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 2));

        configPanel.add(new JLabel("Host:"));
        hostField = new JTextField(15);
        hostField.setToolTipText("Target hostname (e.g., example.com)");
        configPanel.add(hostField);

        configPanel.add(new JLabel("Port:"));
        portSpinner = new JSpinner(new SpinnerNumberModel(443, 1, 65535, 1));
        configPanel.add(portSpinner);

        httpsCheck = new JCheckBox("HTTPS", true);
        configPanel.add(httpsCheck);

        configPanel.add(new JLabel("Base:"));
        basePathField = new JTextField("/", 6);
        configPanel.add(basePathField);

        configPanel.add(Box.createHorizontalStrut(8));

        configPanel.add(new JLabel("Disc. Threads:"));
        discoveryThreadsSpinner = new JSpinner(new SpinnerNumberModel(10, 1, 50, 1));
        configPanel.add(discoveryThreadsSpinner);

        configPanel.add(new JLabel("Scan Threads:"));
        scanThreadsSpinner = new JSpinner(new SpinnerNumberModel(5, 1, 20, 1));
        configPanel.add(scanThreadsSpinner);

        configPanel.add(new JLabel("Delay:"));
        delaySpinner = new JSpinner(new SpinnerNumberModel(100, 0, 5000, 50));
        configPanel.add(delaySpinner);

        aiSelectionCheck = new JCheckBox("AI Smart Select", true);
        aiSelectionCheck.setToolTipText("Use AI to select relevant checks per endpoint (requires AI provider)");
        aiSelectionCheck.setForeground(new Color(103, 58, 183));
        configPanel.add(aiSelectionCheck);

        topPanel.add(configPanel, BorderLayout.CENTER);

        // Controls
        JPanel controlPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 2));

        startButton = new JButton("\uD83C\uDF10 Full Site Scan");
        startButton.setBackground(new Color(244, 67, 54));
        startButton.setForeground(Color.WHITE);
        startButton.setOpaque(true);
        startButton.addActionListener(e -> startSiteScan());
        controlPanel.add(startButton);

        stopButton = new JButton("Stop");
        stopButton.setEnabled(false);
        stopButton.addActionListener(e -> stopScan());
        controlPanel.add(stopButton);

        progressBar = new JProgressBar(0, 100);
        progressBar.setStringPainted(true);
        progressBar.setPreferredSize(new Dimension(180, 22));
        controlPanel.add(progressBar);

        phaseLabel = new JLabel("Phase: —");
        phaseLabel.setFont(phaseLabel.getFont().deriveFont(Font.BOLD));
        controlPanel.add(phaseLabel);

        statusLabel = new JLabel("Ready");
        statusLabel.setForeground(Color.GRAY);
        controlPanel.add(statusLabel);

        JButton exportBtn = new JButton("Export Report");
        exportBtn.addActionListener(e -> exportReport());
        controlPanel.add(exportBtn);

        topPanel.add(controlPanel, BorderLayout.SOUTH);
        add(topPanel, BorderLayout.NORTH);

        // --- Center: Endpoints (left) + Findings (right) ---
        // Endpoints table
        endpointsModel = new DefaultTableModel(EP_COLUMNS, 0) {
            @Override public boolean isCellEditable(int r, int c) { return false; }
        };
        endpointsTable = new JTable(endpointsModel);
        endpointsTable.getColumnModel().getColumn(0).setPreferredWidth(200);
        endpointsTable.getColumnModel().getColumn(1).setPreferredWidth(50);
        endpointsTable.getColumnModel().getColumn(2).setPreferredWidth(100);
        endpointsTable.getColumnModel().getColumn(3).setPreferredWidth(50);
        endpointsTable.getColumnModel().getColumn(4).setPreferredWidth(50);

        // Color endpoints by status
        endpointsTable.setDefaultRenderer(Object.class, new DefaultTableCellRenderer() {
            @Override
            public Component getTableCellRendererComponent(JTable table, Object value,
                    boolean isSelected, boolean hasFocus, int row, int col) {
                Component c = super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, col);
                if (!isSelected && col == 4) {
                    int modelRow = table.convertRowIndexToModel(row);
                    Object findVal = endpointsModel.getValueAt(modelRow, 4);
                    int findings = 0;
                    try { findings = Integer.parseInt(String.valueOf(findVal)); } catch (Exception ignored) {}
                    if (findings > 0) {
                        c.setBackground(new Color(255, 220, 220));
                        c.setForeground(Color.RED);
                    } else {
                        c.setBackground(table.getBackground());
                        c.setForeground(table.getForeground());
                    }
                } else if (!isSelected) {
                    c.setBackground(table.getBackground());
                    c.setForeground(table.getForeground());
                }
                return c;
            }
        });

        // Findings table
        findingsModel = new DefaultTableModel(FIND_COLUMNS, 0) {
            @Override public boolean isCellEditable(int r, int c) { return false; }
        };
        findingsTable = new JTable(findingsModel);
        findingsTable.setAutoCreateRowSorter(true);
        findingsTable.getColumnModel().getColumn(0).setPreferredWidth(70);
        findingsTable.getColumnModel().getColumn(1).setPreferredWidth(150);
        findingsTable.getColumnModel().getColumn(2).setPreferredWidth(180);
        findingsTable.getColumnModel().getColumn(3).setPreferredWidth(80);
        findingsTable.getColumnModel().getColumn(4).setPreferredWidth(80);
        findingsTable.getColumnModel().getColumn(5).setPreferredWidth(200);

        // Severity colors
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
        detailArea = new JTextArea(5, 40);
        detailArea.setEditable(false);
        detailArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));

        findingsTable.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) showFindingDetail();
        });

        // Layout: top endpoints, bottom findings + detail
        JSplitPane tablesSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT,
            new JScrollPane(endpointsTable), new JScrollPane(findingsTable));
        tablesSplit.setResizeWeight(0.35);

        JSplitPane mainSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT,
            tablesSplit, new JScrollPane(detailArea));
        mainSplit.setResizeWeight(0.75);

        add(mainSplit, BorderLayout.CENTER);
    }

    public void setAiProviderSupplier(Supplier<AiProvider> supplier) { this.aiProviderSupplier = supplier; }
    public void setStartCallback(Runnable cb) { this.startCallback = cb; }

    public void startWithEngine(SiteScanEngine eng) {
        this.engine = eng;
        doStartScan();
    }

    /**
     * Populates host/port/https from the currently loaded request in the request panel.
     */
    public void loadFromRequest(String rawRequest) {
        if (rawRequest == null || rawRequest.isEmpty()) return;
        try {
            String host = com.activescann3r.util.HttpUtils.parseHost(rawRequest);
            int port = com.activescann3r.util.HttpUtils.parsePort(rawRequest);
            boolean isHttps = com.activescann3r.util.HttpUtils.isHttps(rawRequest);
            hostField.setText(host);
            portSpinner.setValue(port);
            httpsCheck.setSelected(isHttps);
        } catch (Exception ignored) {}
    }

    private void startSiteScan() {
        String host = hostField.getText().trim();
        if (host.isEmpty()) {
            JOptionPane.showMessageDialog(this, "Enter a target hostname.", "Error", JOptionPane.ERROR_MESSAGE);
            return;
        }
        if (startCallback != null) {
            startCallback.run();
        }
    }

    private void doStartScan() {
        String host = hostField.getText().trim();
        int port = (int) portSpinner.getValue();
        boolean useHttps = httpsCheck.isSelected();
        String basePath = basePathField.getText().trim();
        if (basePath.isEmpty()) basePath = "/";

        // Load built-in directory wordlist
        List<String> wordlist = loadDirectoryWordlist();
        if (wordlist.isEmpty()) {
            statusLabel.setText("No wordlist found");
            return;
        }

        // Clear UI
        endpointsModel.setRowCount(0);
        findingsModel.setRowCount(0);
        detailArea.setText("");
        startButton.setEnabled(false);
        stopButton.setEnabled(true);
        progressBar.setValue(0);

        // Configure engine
        engine.setDiscoveryThreads((int) discoveryThreadsSpinner.getValue());
        engine.setScanThreads((int) scanThreadsSpinner.getValue());
        engine.setScanDelayMs((int) delaySpinner.getValue());
        engine.setUseAiSelection(aiSelectionCheck.isSelected());

        // Wire events
        engine.setOnEvent(event -> SwingUtilities.invokeLater(() -> handleEvent(event)));
        engine.setOnStatus(s -> SwingUtilities.invokeLater(() -> {
            statusLabel.setText(s);
            if (s.startsWith("Site scan complete") || s.startsWith("Error") || s.startsWith("Stopped") || s.startsWith("No scannable")) {
                startButton.setEnabled(true);
                stopButton.setEnabled(false);
            }
        }));

        // Get AI provider
        AiProvider aiProvider = null;
        if (aiSelectionCheck.isSelected() && aiProviderSupplier != null) {
            aiProvider = aiProviderSupplier.get();
        }

        engine.start(host, port, useHttps, basePath, wordlist, aiProvider);
    }

    private void stopScan() {
        if (engine != null) engine.stop();
        startButton.setEnabled(true);
        stopButton.setEnabled(false);
        statusLabel.setText("Stopped");
    }

    private void handleEvent(SiteScanEvent event) {
        switch (event.type) {
            case DISCOVERY_PROGRESS:
                phaseLabel.setText("Phase: Discovery");
                int total = event.count2 > 0 ? event.count2 : 1;
                progressBar.setValue(Math.min(100, event.count1 * 100 / total));
                progressBar.setString("Discovery: " + event.count1 + "/" + event.count2);
                break;

            case ENDPOINT_DISCOVERED:
                endpointsModel.addRow(new Object[]{
                    event.path, event.statusCode, "Discovered", "—", "—"
                });
                break;

            case DISCOVERY_COMPLETE:
                phaseLabel.setText("Phase: Scanning");
                progressBar.setValue(0);
                progressBar.setString("0/" + event.count2 + " endpoints");
                break;

            case ENDPOINT_STARTED:
                progressBar.setValue(Math.min(100, event.count1 * 100 / Math.max(1, event.count2)));
                progressBar.setString(event.count1 + "/" + event.count2 + " endpoints");
                updateEndpointRow(event.path, "Scanning...", null, null);
                break;

            case ENDPOINT_AI_ANALYSIS:
                updateEndpointRow(event.path, "AI analyzing...", null, null);
                break;

            case ENDPOINT_COMPLETE:
                updateEndpointRow(event.path, "Done", null, String.valueOf(event.count1));
                break;

            case FINDING_DISCOVERED:
                if (event.finding != null) {
                    ScanResult f = event.finding;
                    findingsModel.addRow(new Object[]{
                        f.getSeverity().name(), event.path, f.getCheckName(),
                        f.getCategory().name(), f.getParameter(),
                        truncate(f.getEvidence(), 80)
                    });
                }
                break;

            case SCAN_COMPLETE:
                phaseLabel.setText("Phase: Complete");
                progressBar.setValue(100);
                progressBar.setString(event.count1 + " endpoints, " + event.count2 + " findings");
                break;
        }
    }

    private void updateEndpointRow(String path, String phase, String checks, String findings) {
        for (int i = 0; i < endpointsModel.getRowCount(); i++) {
            if (path.equals(endpointsModel.getValueAt(i, 0))) {
                if (phase != null) endpointsModel.setValueAt(phase, i, 2);
                if (checks != null) endpointsModel.setValueAt(checks, i, 3);
                if (findings != null) endpointsModel.setValueAt(findings, i, 4);
                return;
            }
        }
    }

    private void showFindingDetail() {
        int row = findingsTable.getSelectedRow();
        if (row < 0) return;
        int modelRow = findingsTable.convertRowIndexToModel(row);

        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < FIND_COLUMNS.length; i++) {
            sb.append(FIND_COLUMNS[i]).append(": ").append(findingsModel.getValueAt(modelRow, i)).append("\n");
        }

        // Find matching endpoint status for AI info
        String endpointPath = String.valueOf(findingsModel.getValueAt(modelRow, 1));
        if (engine != null) {
            for (SiteScanEngine.EndpointScanStatus ess : engine.getEndpointStatuses()) {
                if (ess.path.equals(endpointPath)) {
                    sb.append("\n--- Endpoint Info ---\n");
                    sb.append("AI Categories: ").append(ess.selectedCategories).append("\n");
                    if (!ess.riskLevel.isEmpty()) sb.append("Risk Level: ").append(ess.riskLevel).append("\n");
                    if (!ess.aiReasoning.isEmpty()) sb.append("AI Reasoning: ").append(ess.aiReasoning).append("\n");
                    break;
                }
            }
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
        md.append("# Full Site Scan Report\n\n");
        md.append("**Date:** ").append(java.time.LocalDateTime.now()).append("\n");
        md.append("**Target:** ").append(hostField.getText()).append("\n");
        md.append("**Endpoints Scanned:** ").append(endpointsModel.getRowCount()).append("\n");
        md.append("**Total Findings:** ").append(findingsModel.getRowCount()).append("\n\n");

        // Summary by severity
        int critical = 0, high = 0, medium = 0, low = 0, info = 0;
        for (int i = 0; i < findingsModel.getRowCount(); i++) {
            String sev = String.valueOf(findingsModel.getValueAt(i, 0)).toLowerCase();
            switch (sev) {
                case "critical": critical++; break;
                case "high": high++; break;
                case "medium": medium++; break;
                case "low": low++; break;
                case "info": info++; break;
            }
        }
        md.append("## Severity Summary\n\n");
        md.append("| Severity | Count |\n|----------|-------|\n");
        if (critical > 0) md.append("| CRITICAL | ").append(critical).append(" |\n");
        if (high > 0) md.append("| HIGH | ").append(high).append(" |\n");
        if (medium > 0) md.append("| MEDIUM | ").append(medium).append(" |\n");
        if (low > 0) md.append("| LOW | ").append(low).append(" |\n");
        if (info > 0) md.append("| INFO | ").append(info).append(" |\n");

        md.append("\n## Findings\n\n");
        md.append("| Severity | Endpoint | Check | Category | Parameter | Evidence |\n");
        md.append("|----------|----------|-------|----------|-----------|----------|\n");

        for (int i = 0; i < findingsModel.getRowCount(); i++) {
            md.append("| ");
            for (int j = 0; j < FIND_COLUMNS.length; j++) {
                Object val = findingsModel.getValueAt(i, j);
                md.append(val != null ? val.toString().replace("|", "\\|") : "").append(" | ");
            }
            md.append("\n");
        }

        // Endpoints overview
        md.append("\n## Endpoints Scanned\n\n");
        md.append("| Path | HTTP Status | Findings |\n|------|------------|----------|\n");
        for (int i = 0; i < endpointsModel.getRowCount(); i++) {
            md.append("| ").append(endpointsModel.getValueAt(i, 0))
              .append(" | ").append(endpointsModel.getValueAt(i, 1))
              .append(" | ").append(endpointsModel.getValueAt(i, 4))
              .append(" |\n");
        }

        java.awt.Toolkit.getDefaultToolkit().getSystemClipboard().setContents(
            new java.awt.datatransfer.StringSelection(md.toString()), null);
        JOptionPane.showMessageDialog(this,
            "Markdown report copied to clipboard (" + findingsModel.getRowCount() + " findings across " +
            endpointsModel.getRowCount() + " endpoints).",
            "Export", JOptionPane.INFORMATION_MESSAGE);
    }

    private List<String> loadDirectoryWordlist() {
        List<String> words = new java.util.ArrayList<>();
        try (java.io.InputStream is = getClass().getResourceAsStream("/wordlists/directories.txt");
             java.io.BufferedReader br = new java.io.BufferedReader(new java.io.InputStreamReader(is))) {
            String line;
            while ((line = br.readLine()) != null) {
                line = line.trim();
                if (!line.isEmpty() && !line.startsWith("#")) {
                    words.add(line);
                }
            }
        } catch (Exception e) {
            // Fallback minimal wordlist
            words.addAll(java.util.Arrays.asList(
                "admin", "api", "login", "dashboard", "config", "test", "backup",
                "uploads", "images", "css", "js", "static", "assets", "docs",
                "console", "portal", "wp-admin", "phpmyadmin", ".git", ".env",
                "robots.txt", "sitemap.xml", "swagger", "graphql", "health"
            ));
        }
        return words;
    }

    private static String truncate(String s, int max) {
        if (s == null) return "";
        return s.length() <= max ? s : s.substring(0, max - 3) + "...";
    }
}

package com.activescann3r.ui;

import com.activescann3r.discovery.ParamDiscoveryEngine;
import com.activescann3r.discovery.ParamDiscoveryEngine.ParamDiscoveryResult;

import javax.swing.*;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.util.List;
import java.util.function.Supplier;

/**
 * UI panel for parameter discovery feature.
 * Allows fuzzing parameter names to find hidden/undocumented parameters.
 */
public class ParamDiscoveryPanel extends JPanel {

    private final JTextArea paramNamesArea;
    private final JTextField testValueField;
    private final JComboBox<String> locationCombo;
    private final JSpinner threadSpinner;
    private final JButton startButton;
    private final JButton stopButton;
    private final JProgressBar progressBar;
    private final JLabel statusLabel;
    private final DefaultTableModel tableModel;
    private final JTable resultsTable;

    private ParamDiscoveryEngine engine;
    private Supplier<String> requestSupplier; // supplies current request from RequestPanel
    private Runnable startCallback; // callback injected from FastIntruderTab to create engine with MontoyaApi

    private static final String[] COLUMNS = {"Parameter", "Status", "Length", "Time (ms)", "Interesting", "Reason"};

    public ParamDiscoveryPanel() {
        setLayout(new BorderLayout(8, 8));
        setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

        // --- Left: parameter names input ---
        JPanel leftPanel = new JPanel(new BorderLayout(4, 4));
        leftPanel.setBorder(BorderFactory.createTitledBorder("Parameter Names"));

        paramNamesArea = new JTextArea(15, 20);
        paramNamesArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        // Pre-fill with built-in names
        paramNamesArea.setText(String.join("\n", ParamDiscoveryEngine.getBuiltInParamNames()));
        leftPanel.add(new JScrollPane(paramNamesArea), BorderLayout.CENTER);

        JPanel leftButtons = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 2));
        JButton loadBuiltIn = new JButton("Load Built-in");
        loadBuiltIn.addActionListener(e -> paramNamesArea.setText(
            String.join("\n", ParamDiscoveryEngine.getBuiltInParamNames())));
        JButton clearBtn = new JButton("Clear");
        clearBtn.addActionListener(e -> paramNamesArea.setText(""));
        JButton loadFileBtn = new JButton("Load File...");
        loadFileBtn.addActionListener(e -> loadFromFile());
        leftButtons.add(loadBuiltIn);
        leftButtons.add(loadFileBtn);
        leftButtons.add(clearBtn);
        leftPanel.add(leftButtons, BorderLayout.SOUTH);

        // --- Top-right: config + controls ---
        JPanel configPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 4));
        configPanel.add(new JLabel("Test value:"));
        testValueField = new JTextField("1", 8);
        testValueField.setToolTipText("Value sent with each test parameter (e.g., 1, test, true)");
        configPanel.add(testValueField);

        configPanel.add(new JLabel("Location:"));
        locationCombo = new JComboBox<>(new String[]{"query", "body"});
        configPanel.add(locationCombo);

        configPanel.add(new JLabel("Threads:"));
        threadSpinner = new JSpinner(new SpinnerNumberModel(10, 1, 50, 1));
        configPanel.add(threadSpinner);

        startButton = new JButton("Start Discovery");
        startButton.setBackground(new Color(76, 175, 80));
        startButton.setForeground(Color.WHITE);
        startButton.setOpaque(true);
        startButton.addActionListener(e -> startDiscovery());
        configPanel.add(startButton);

        stopButton = new JButton("Stop");
        stopButton.setEnabled(false);
        stopButton.addActionListener(e -> stopDiscovery());
        configPanel.add(stopButton);

        progressBar = new JProgressBar(0, 100);
        progressBar.setStringPainted(true);
        progressBar.setPreferredSize(new Dimension(150, 22));
        configPanel.add(progressBar);

        statusLabel = new JLabel("Ready");
        configPanel.add(statusLabel);

        // --- Center-right: results table ---
        tableModel = new DefaultTableModel(COLUMNS, 0) {
            @Override public boolean isCellEditable(int row, int col) { return false; }
        };
        resultsTable = new JTable(tableModel);
        resultsTable.setAutoCreateRowSorter(true);
        resultsTable.getColumnModel().getColumn(0).setPreferredWidth(120);
        resultsTable.getColumnModel().getColumn(4).setPreferredWidth(80);
        resultsTable.getColumnModel().getColumn(5).setPreferredWidth(250);

        // Highlight interesting rows
        resultsTable.setDefaultRenderer(Object.class, new DefaultTableCellRenderer() {
            @Override
            public Component getTableCellRendererComponent(JTable table, Object value,
                    boolean isSelected, boolean hasFocus, int row, int col) {
                Component c = super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, col);
                if (!isSelected) {
                    int modelRow = table.convertRowIndexToModel(row);
                    Object interesting = tableModel.getValueAt(modelRow, 4);
                    if ("✓".equals(interesting)) {
                        c.setBackground(new Color(255, 235, 200)); // light orange highlight
                        c.setForeground(Color.BLACK);
                    } else {
                        c.setBackground(table.getBackground());
                        c.setForeground(table.getForeground());
                    }
                }
                return c;
            }
        });

        JPanel rightPanel = new JPanel(new BorderLayout(4, 4));
        rightPanel.add(configPanel, BorderLayout.NORTH);
        rightPanel.add(new JScrollPane(resultsTable), BorderLayout.CENTER);

        // Export button at bottom
        JPanel bottomPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        JButton exportBtn = new JButton("Export Interesting");
        exportBtn.addActionListener(e -> exportInteresting());
        bottomPanel.add(exportBtn);
        rightPanel.add(bottomPanel, BorderLayout.SOUTH);

        // Split left/right
        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, leftPanel, rightPanel);
        split.setResizeWeight(0.25);
        add(split, BorderLayout.CENTER);
    }

    /** Set the supplier that provides the current request text. */
    public void setRequestSupplier(Supplier<String> supplier) {
        this.requestSupplier = supplier;
    }

    /** Set callback that creates an engine with MontoyaApi and calls startWithEngine(). */
    public void setStartCallback(Runnable callback) {
        this.startCallback = callback;
    }

    private void startDiscovery() {
        if (requestSupplier == null) {
            JOptionPane.showMessageDialog(this, "No request loaded.", "Error", JOptionPane.ERROR_MESSAGE);
            return;
        }
        String rawRequest = requestSupplier.get();
        if (rawRequest == null || rawRequest.trim().isEmpty()) {
            JOptionPane.showMessageDialog(this, "No request loaded. Send a request to Fast Intruder first.",
                "Error", JOptionPane.ERROR_MESSAGE);
            return;
        }

        String text = paramNamesArea.getText().trim();
        if (text.isEmpty()) {
            JOptionPane.showMessageDialog(this, "No parameter names loaded.", "Error", JOptionPane.ERROR_MESSAGE);
            return;
        }

        java.util.List<String> paramNames = new java.util.ArrayList<>();
        for (String line : text.split("\\n")) {
            String trimmed = line.trim();
            if (!trimmed.isEmpty() && !trimmed.startsWith("#")) {
                paramNames.add(trimmed);
            }
        }

        tableModel.setRowCount(0);
        startButton.setEnabled(false);
        stopButton.setEnabled(true);
        statusLabel.setText("Running...");

        // Delegate to callback which creates engine with MontoyaApi
        if (startCallback != null) {
            startCallback.run();
        } else {
            JOptionPane.showMessageDialog(this,
                "Parameter Discovery engine not configured.",
                "Error", JOptionPane.ERROR_MESSAGE);
            startButton.setEnabled(true);
            stopButton.setEnabled(false);
        }
    }

    /**
     * Start discovery with an externally created engine (which has MontoyaApi).
     */
    public void startWithEngine(ParamDiscoveryEngine eng) {
        if (requestSupplier == null) return;
        String rawRequest = requestSupplier.get();
        if (rawRequest == null || rawRequest.trim().isEmpty()) return;

        String text = paramNamesArea.getText().trim();
        if (text.isEmpty()) return;

        java.util.List<String> paramNames = new java.util.ArrayList<>();
        for (String line : text.split("\\n")) {
            String trimmed = line.trim();
            if (!trimmed.isEmpty() && !trimmed.startsWith("#")) {
                paramNames.add(trimmed);
            }
        }

        engine = eng;
        tableModel.setRowCount(0);
        startButton.setEnabled(false);
        stopButton.setEnabled(true);
        statusLabel.setText("Discovering " + paramNames.size() + " parameters...");

        engine.setOnResult(result -> SwingUtilities.invokeLater(() -> {
            tableModel.addRow(new Object[]{
                result.paramName,
                result.statusCode,
                result.responseLength,
                result.timeMs,
                result.interesting ? "✓" : "",
                result.reason
            });
        }));

        engine.setOnProgress(progress -> SwingUtilities.invokeLater(() -> {
            int pct = (progress[1] > 0) ? (progress[0] * 100 / progress[1]) : 0;
            progressBar.setValue(pct);
            progressBar.setString(progress[0] + " / " + progress[1]);
            if (progress[0] >= progress[1]) {
                statusLabel.setText("Done — " + countInteresting() + " interesting found");
                startButton.setEnabled(true);
                stopButton.setEnabled(false);
            }
        }));

        String location = (String) locationCombo.getSelectedItem();
        String testValue = testValueField.getText().trim();
        int threads = (int) threadSpinner.getValue();
        engine.start(rawRequest, paramNames, location, testValue, threads);
    }

    private void stopDiscovery() {
        if (engine != null) engine.stop();
        startButton.setEnabled(true);
        stopButton.setEnabled(false);
        statusLabel.setText("Stopped — " + countInteresting() + " interesting found");
    }

    private int countInteresting() {
        int count = 0;
        for (int i = 0; i < tableModel.getRowCount(); i++) {
            if ("✓".equals(tableModel.getValueAt(i, 4))) count++;
        }
        return count;
    }

    private void exportInteresting() {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < tableModel.getRowCount(); i++) {
            if ("✓".equals(tableModel.getValueAt(i, 4))) {
                sb.append(tableModel.getValueAt(i, 0)).append("\n");
            }
        }
        if (sb.length() == 0) {
            JOptionPane.showMessageDialog(this, "No interesting parameters found.", "Export", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        // Copy to clipboard
        java.awt.Toolkit.getDefaultToolkit().getSystemClipboard().setContents(
            new java.awt.datatransfer.StringSelection(sb.toString()), null);
        JOptionPane.showMessageDialog(this,
            countInteresting() + " parameter names copied to clipboard.",
            "Export", JOptionPane.INFORMATION_MESSAGE);
    }

    private void loadFromFile() {
        JFileChooser fc = new JFileChooser();
        fc.setDialogTitle("Load parameter names");
        if (fc.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
            try {
                java.util.List<String> lines = java.nio.file.Files.readAllLines(fc.getSelectedFile().toPath());
                paramNamesArea.setText(String.join("\n", lines));
            } catch (Exception ex) {
                JOptionPane.showMessageDialog(this, "Error: " + ex.getMessage(), "Error", JOptionPane.ERROR_MESSAGE);
            }
        }
    }
}

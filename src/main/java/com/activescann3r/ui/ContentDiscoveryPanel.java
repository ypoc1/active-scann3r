package com.activescann3r.ui;

import com.activescann3r.discovery.ContentDiscoveryEngine;
import com.activescann3r.discovery.ContentDiscoveryEngine.ContentResult;

import javax.swing.*;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.util.function.Supplier;

/**
 * UI panel for recursive content/directory discovery.
 */
public class ContentDiscoveryPanel extends JPanel {

    private final JTextField hostField;
    private final JSpinner portSpinner;
    private final JCheckBox httpsCheck;
    private final JTextField basePathField;
    private final JTextArea wordlistArea;
    private final JSpinner threadSpinner;
    private final JSpinner depthSpinner;
    private final JCheckBox recursiveCheck;
    private final JCheckBox extensionsCheck;
    private final JTextField extensionsField;
    private final JButton startButton;
    private final JButton stopButton;
    private final JProgressBar progressBar;
    private final JLabel statusLabel;
    private final DefaultTableModel tableModel;
    private final JTable resultsTable;

    private ContentDiscoveryEngine engine;
    private Supplier<String[]> hostInfoSupplier; // supplies [host, port, https] from request

    private static final String[] COLUMNS = {"Path", "Status", "Length", "Time (ms)", "Depth", "Redirect"};

    public ContentDiscoveryPanel() {
        setLayout(new BorderLayout(8, 8));
        setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

        // --- Left: Wordlist ---
        JPanel leftPanel = new JPanel(new BorderLayout(4, 4));
        leftPanel.setBorder(BorderFactory.createTitledBorder("Wordlist"));
        wordlistArea = new JTextArea(15, 18);
        wordlistArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        leftPanel.add(new JScrollPane(wordlistArea), BorderLayout.CENTER);

        JPanel leftButtons = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 2));
        JButton loadFileBtn = new JButton("Load File...");
        loadFileBtn.addActionListener(e -> loadWordlistFile());
        JButton loadBuiltIn = new JButton("Load Built-in");
        loadBuiltIn.addActionListener(e -> loadBuiltInWordlist());
        leftButtons.add(loadBuiltIn);
        leftButtons.add(loadFileBtn);
        leftPanel.add(leftButtons, BorderLayout.SOUTH);

        // --- Right top: Config ---
        JPanel configPanel = new JPanel(new GridBagLayout());
        configPanel.setBorder(BorderFactory.createTitledBorder("Target & Settings"));
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(3, 6, 3, 6);
        gbc.fill = GridBagConstraints.HORIZONTAL;

        hostField = new JTextField("example.com", 20);
        portSpinner = new JSpinner(new SpinnerNumberModel(443, 1, 65535, 1));
        httpsCheck = new JCheckBox("HTTPS", true);
        basePathField = new JTextField("/", 15);
        threadSpinner = new JSpinner(new SpinnerNumberModel(10, 1, 50, 1));
        depthSpinner = new JSpinner(new SpinnerNumberModel(2, 0, 10, 1));
        recursiveCheck = new JCheckBox("Recursive scan", true);
        extensionsCheck = new JCheckBox("Test extensions", false);
        extensionsField = new JTextField(".php,.html,.js,.json,.xml,.txt,.bak,.old,.conf", 30);
        extensionsField.setEnabled(false);
        extensionsCheck.addActionListener(e -> extensionsField.setEnabled(extensionsCheck.isSelected()));

        int row = 0;
        addField(configPanel, gbc, row++, "Host:", hostField);
        // Port + HTTPS on same row
        JPanel portPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        portPanel.add(portSpinner);
        portPanel.add(httpsCheck);
        addField(configPanel, gbc, row++, "Port:", portPanel);
        addField(configPanel, gbc, row++, "Base path:", basePathField);
        addField(configPanel, gbc, row++, "Threads:", threadSpinner);
        addField(configPanel, gbc, row++, "Max depth:", depthSpinner);

        gbc.gridx = 0; gbc.gridy = row; gbc.gridwidth = 2;
        configPanel.add(recursiveCheck, gbc);
        row++;
        gbc.gridy = row; gbc.gridwidth = 2;
        configPanel.add(extensionsCheck, gbc);
        row++;
        gbc.gridwidth = 1;
        addField(configPanel, gbc, row++, "Extensions:", extensionsField);

        // Controls
        JPanel controlPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 4));
        startButton = new JButton("Start Discovery");
        startButton.setBackground(new Color(76, 175, 80));
        startButton.setForeground(Color.WHITE);
        startButton.setOpaque(true);
        startButton.addActionListener(e -> startDiscovery());

        stopButton = new JButton("Stop");
        stopButton.setEnabled(false);
        stopButton.addActionListener(e -> stopDiscovery());

        progressBar = new JProgressBar(0, 100);
        progressBar.setStringPainted(true);
        progressBar.setPreferredSize(new Dimension(180, 22));

        statusLabel = new JLabel("Ready");

        controlPanel.add(startButton);
        controlPanel.add(stopButton);
        controlPanel.add(progressBar);
        controlPanel.add(statusLabel);

        JPanel rightTopPanel = new JPanel(new BorderLayout());
        rightTopPanel.add(configPanel, BorderLayout.CENTER);
        rightTopPanel.add(controlPanel, BorderLayout.SOUTH);

        // --- Results table ---
        tableModel = new DefaultTableModel(COLUMNS, 0) {
            @Override public boolean isCellEditable(int row2, int col) { return false; }
        };
        resultsTable = new JTable(tableModel);
        resultsTable.setAutoCreateRowSorter(true);
        resultsTable.getColumnModel().getColumn(0).setPreferredWidth(300);
        resultsTable.getColumnModel().getColumn(5).setPreferredWidth(200);

        // Color-code by status
        resultsTable.setDefaultRenderer(Object.class, new DefaultTableCellRenderer() {
            @Override
            public Component getTableCellRendererComponent(JTable table, Object value,
                    boolean isSelected, boolean hasFocus, int r, int col) {
                Component c = super.getTableCellRendererComponent(table, value, isSelected, hasFocus, r, col);
                if (!isSelected) {
                    int modelRow = table.convertRowIndexToModel(r);
                    Object statusObj = tableModel.getValueAt(modelRow, 1);
                    int status = 0;
                    try { status = Integer.parseInt(statusObj.toString()); } catch (Exception ignored) {}

                    if (status >= 200 && status < 300) {
                        c.setBackground(new Color(220, 255, 220)); // green
                    } else if (status >= 300 && status < 400) {
                        c.setBackground(new Color(220, 230, 255)); // blue
                    } else if (status == 403) {
                        c.setBackground(new Color(255, 245, 200)); // yellow
                    } else {
                        c.setBackground(table.getBackground());
                    }
                    c.setForeground(Color.BLACK);
                }
                return c;
            }
        });

        // Right panel layout
        JPanel rightPanel = new JPanel(new BorderLayout(4, 4));
        rightPanel.add(rightTopPanel, BorderLayout.NORTH);
        rightPanel.add(new JScrollPane(resultsTable), BorderLayout.CENTER);

        // Export button
        JPanel bottomPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        JButton exportBtn = new JButton("Export Found Paths");
        exportBtn.addActionListener(e -> exportPaths());
        bottomPanel.add(exportBtn);
        rightPanel.add(bottomPanel, BorderLayout.SOUTH);

        // Main split
        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, leftPanel, rightPanel);
        split.setResizeWeight(0.2);
        add(split, BorderLayout.CENTER);
    }

    /** Set supplier for host info from current request [host, port, https]. */
    public void setHostInfoSupplier(Supplier<String[]> supplier) {
        this.hostInfoSupplier = supplier;
    }

    /** Set the engine (created with MontoyaApi in FastIntruderTab). */
    public void setEngine(ContentDiscoveryEngine engine) {
        this.engine = engine;
    }

    /**
     * Start discovery using the externally provided engine.
     */
    public void startWithEngine(ContentDiscoveryEngine eng) {
        this.engine = eng;
        startDiscovery();
    }

    private void startDiscovery() {
        if (engine == null) {
            JOptionPane.showMessageDialog(this, "Engine not configured.", "Error", JOptionPane.ERROR_MESSAGE);
            return;
        }

        String text = wordlistArea.getText().trim();
        if (text.isEmpty()) {
            JOptionPane.showMessageDialog(this, "Load a wordlist first.", "Error", JOptionPane.ERROR_MESSAGE);
            return;
        }

        java.util.List<String> wordlist = new java.util.ArrayList<>();
        for (String line : text.split("\\n")) {
            String trimmed = line.trim();
            if (!trimmed.isEmpty() && !trimmed.startsWith("#")) {
                wordlist.add(trimmed);
            }
        }

        tableModel.setRowCount(0);
        startButton.setEnabled(false);
        stopButton.setEnabled(true);
        statusLabel.setText("Scanning...");

        String host = hostField.getText().trim();
        int port = (int) portSpinner.getValue();
        boolean useHttps = httpsCheck.isSelected();
        String basePath = basePathField.getText().trim();
        int threads = (int) threadSpinner.getValue();
        int depth = (int) depthSpinner.getValue();
        boolean recursive = recursiveCheck.isSelected();

        engine.setMaxDepth(depth);
        if (extensionsCheck.isSelected()) {
            engine.setTestExtensions(true);
            java.util.Set<String> exts = new java.util.HashSet<>();
            for (String ext : extensionsField.getText().split(",")) {
                exts.add(ext.trim());
            }
            engine.setExtensions(exts);
        }

        engine.setOnResult(result -> SwingUtilities.invokeLater(() -> {
            tableModel.addRow(new Object[]{
                result.path, result.statusCode, result.responseLength,
                result.timeMs, result.depth, result.redirect
            });
        }));

        engine.setOnProgress(progress -> SwingUtilities.invokeLater(() -> {
            int total = progress[1] > 0 ? progress[1] : 1;
            int pct = Math.min(100, progress[0] * 100 / total);
            progressBar.setValue(pct);
            progressBar.setString(progress[0] + " / " + progress[1]);
        }));

        engine.setOnStatus(status -> SwingUtilities.invokeLater(() -> {
            statusLabel.setText(status);
            if (status.startsWith("Done")) {
                startButton.setEnabled(true);
                stopButton.setEnabled(false);
            }
        }));

        engine.start(host, port, useHttps, basePath, wordlist, threads, recursive);
    }

    private void stopDiscovery() {
        if (engine != null) engine.stop();
        startButton.setEnabled(true);
        stopButton.setEnabled(false);
        statusLabel.setText("Stopped");
    }

    private void exportPaths() {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < tableModel.getRowCount(); i++) {
            sb.append(tableModel.getValueAt(i, 0)).append("\n");
        }
        if (sb.length() == 0) {
            JOptionPane.showMessageDialog(this, "No results to export.", "Export", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        java.awt.Toolkit.getDefaultToolkit().getSystemClipboard().setContents(
            new java.awt.datatransfer.StringSelection(sb.toString()), null);
        JOptionPane.showMessageDialog(this,
            tableModel.getRowCount() + " paths copied to clipboard.", "Export", JOptionPane.INFORMATION_MESSAGE);
    }

    private void loadWordlistFile() {
        JFileChooser fc = new JFileChooser();
        fc.setDialogTitle("Load wordlist");
        if (fc.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
            try {
                java.util.List<String> lines = java.nio.file.Files.readAllLines(fc.getSelectedFile().toPath());
                wordlistArea.setText(String.join("\n", lines));
            } catch (Exception ex) {
                JOptionPane.showMessageDialog(this, "Error: " + ex.getMessage(), "Error", JOptionPane.ERROR_MESSAGE);
            }
        }
    }

    private void loadBuiltInWordlist() {
        try {
            java.io.InputStream is = getClass().getResourceAsStream("/wordlists/directories.txt");
            if (is != null) {
                java.io.BufferedReader reader = new java.io.BufferedReader(new java.io.InputStreamReader(is));
                StringBuilder sb = new StringBuilder();
                String line;
                while ((line = reader.readLine()) != null) {
                    sb.append(line).append("\n");
                }
                wordlistArea.setText(sb.toString());
                reader.close();
            }
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this, "Error: " + ex.getMessage(), "Error", JOptionPane.ERROR_MESSAGE);
        }
    }

    private static void addField(JPanel panel, GridBagConstraints gbc, int row, String label, JComponent field) {
        gbc.gridx = 0; gbc.gridy = row; gbc.weightx = 0; gbc.gridwidth = 1; gbc.anchor = GridBagConstraints.EAST;
        panel.add(new JLabel(label), gbc);
        gbc.gridx = 1; gbc.weightx = 1.0; gbc.anchor = GridBagConstraints.WEST;
        panel.add(field, gbc);
    }
}

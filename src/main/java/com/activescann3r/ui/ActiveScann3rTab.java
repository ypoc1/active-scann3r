package com.activescann3r.ui;

import burp.api.montoya.MontoyaApi;

import com.activescann3r.scanner.ActiveScanEngine;
import com.activescann3r.scanner.SiteScanEngine;
import com.activescann3r.discovery.ContentDiscoveryEngine;
import com.activescann3r.discovery.ParamDiscoveryEngine;

import javax.swing.*;
import java.awt.*;

/**
 * Main tab for the Active Scann3r extension.
 *
 * Layout:
 * <pre>
 *   +-----------------------------------------------+
 *   | Request (JTextArea — paste or context menu)    |
 *   +-----------------------------------------------+
 *   | Tabs: Active Scanner | Content Discovery |     |
 *   |       Param Discovery | Site Scan | AI Settings|
 *   +-----------------------------------------------+
 * </pre>
 */
public class ActiveScann3rTab extends JPanel {

    private final MontoyaApi api;
    private final JTextArea requestArea;
    private AiSettingsPanel aiSettingsPanel;
    private SiteScanPanel siteScanPanel;

    public ActiveScann3rTab(MontoyaApi api) {
        super(new BorderLayout());
        this.api = api;

        // --- TOP: Request panel ---
        JPanel requestPanel = new JPanel(new BorderLayout(5, 5));
        requestPanel.setBorder(BorderFactory.createTitledBorder("Request"));

        requestArea = new JTextArea(12, 80);
        requestArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        requestArea.setLineWrap(false);
        JScrollPane requestScroll = new JScrollPane(requestArea);

        JLabel hintLabel = new JLabel("Paste a request or use the context menu: Send to Active Scann3r");
        hintLabel.setFont(hintLabel.getFont().deriveFont(Font.ITALIC, 11f));
        hintLabel.setBorder(BorderFactory.createEmptyBorder(2, 4, 2, 0));

        requestPanel.add(requestScroll, BorderLayout.CENTER);
        requestPanel.add(hintLabel, BorderLayout.SOUTH);

        // --- AI Settings panel (initialize first, referenced by other tabs) ---
        aiSettingsPanel = new AiSettingsPanel();

        // --- Active Scanner tab ---
        ActiveScanPanel activeScanPanel = new ActiveScanPanel();
        activeScanPanel.setRequestSupplier(() -> requestArea.getText());
        activeScanPanel.setStartCallback(() -> {
            ActiveScanEngine scanEngine = new ActiveScanEngine(api);
            activeScanPanel.startWithEngine(scanEngine);
        });
        activeScanPanel.setAiProviderSupplier(() -> {
            if (aiSettingsPanel != null) return aiSettingsPanel.getConfiguredProvider();
            return null;
        });

        // --- Content Discovery tab ---
        ContentDiscoveryPanel contentDiscoveryPanel = new ContentDiscoveryPanel();
        contentDiscoveryPanel.setEngine(new ContentDiscoveryEngine(api));

        // --- Param Discovery tab ---
        ParamDiscoveryPanel paramDiscoveryPanel = new ParamDiscoveryPanel();
        paramDiscoveryPanel.setRequestSupplier(() -> requestArea.getText());
        paramDiscoveryPanel.setStartCallback(() -> {
            ParamDiscoveryEngine pdEngine = new ParamDiscoveryEngine(api);
            paramDiscoveryPanel.startWithEngine(pdEngine);
        });

        // --- Site Scan tab ---
        siteScanPanel = new SiteScanPanel();
        siteScanPanel.setAiProviderSupplier(() -> {
            if (aiSettingsPanel != null) return aiSettingsPanel.getConfiguredProvider();
            return null;
        });
        siteScanPanel.setStartCallback(() -> {
            SiteScanEngine siteScanEngine = new SiteScanEngine(api);
            siteScanPanel.startWithEngine(siteScanEngine);
        });

        // --- CENTER: Tabbed pane ---
        JTabbedPane tabbedPane = new JTabbedPane();
        tabbedPane.addTab("Active Scanner", activeScanPanel);
        tabbedPane.addTab("Content Discovery", contentDiscoveryPanel);
        tabbedPane.addTab("Param Discovery", paramDiscoveryPanel);
        tabbedPane.addTab("\uD83C\uDF10 Site Scan", siteScanPanel);
        tabbedPane.addTab("AI Settings", aiSettingsPanel);

        // --- Assemble layout ---
        add(requestPanel, BorderLayout.NORTH);
        add(tabbedPane, BorderLayout.CENTER);
    }

    /**
     * Loads a raw HTTP request into the request area and auto-populates
     * the Site Scan panel with the target from the request.
     *
     * @param rawRequest the full raw HTTP request string
     */
    public void loadRequest(String rawRequest) {
        SwingUtilities.invokeLater(() -> {
            requestArea.setText(rawRequest);
            requestArea.setCaretPosition(0);
            if (siteScanPanel != null) siteScanPanel.loadFromRequest(rawRequest);
        });
    }
}

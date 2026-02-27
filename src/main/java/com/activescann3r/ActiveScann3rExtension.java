package com.activescann3r;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;

import com.activescann3r.ui.ActiveScann3rTab;

import javax.swing.*;
import java.awt.*;
import java.util.ArrayList;
import java.util.List;

public class ActiveScann3rExtension implements BurpExtension {

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Active Scann3r");

        ActiveScann3rTab tab = new ActiveScann3rTab(api);

        api.userInterface().registerSuiteTab("Active Scann3r", tab);

        api.userInterface().registerContextMenuItemsProvider(new ContextMenuItemsProvider() {
            @Override
            public List<Component> provideMenuItems(ContextMenuEvent event) {
                List<Component> menuItems = new ArrayList<>();

                JMenuItem sendItem = new JMenuItem("Send to Active Scann3r");
                sendItem.addActionListener(e -> {
                    List<HttpRequestResponse> selectedMessages = event.selectedRequestResponses();
                    if (!selectedMessages.isEmpty()) {
                        HttpRequestResponse selected = selectedMessages.get(0);
                        if (selected.request() != null) {
                            String rawRequest = selected.request().toString();
                            SwingUtilities.invokeLater(() -> tab.loadRequest(rawRequest));
                        }
                    }
                });
                menuItems.add(sendItem);

                return menuItems;
            }
        });

        api.logging().logToOutput("Active Scann3r loaded");
    }
}

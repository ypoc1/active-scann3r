# Active Scann3r

A Burp Suite extension for active vulnerability scanning with AI-powered smart check selection.

## Features

- **Active Scanner** — 40+ built-in security checks (SQLi, XSS, SSTI, SSRF, RCE, path traversal, header injection, info leaks)
- **Smart Scan (AI)** — AI analyzes each request and selects only relevant scan checks, reducing noise and scan time
- **Content Discovery** — Directory/file brute-forcing with recursive crawling, extension testing, and custom wordlists
- **Parameter Discovery** — Discovers hidden GET/POST parameters on endpoints
- **Site Scan** — Full pipeline: Content Discovery → AI Smart Scan → Active Scan across all discovered endpoints
- **AI Settings** — Configure Claude Code, Codex CLI, or Gemini CLI as AI provider

## Requirements

- Burp Suite (Professional or Community) with Montoya API support
- Java 17+
- (Optional) Claude Code / Codex CLI / Gemini CLI for AI features

## Build

```bash
./gradlew build -x test
```

The JAR will be at `build/libs/active-scann3r-1.0.0.jar`.

## Install

1. Build the JAR (see above)
2. In Burp Suite: Extensions → Add → Select `active-scann3r-1.0.0.jar`
3. The "Active Scann3r" tab will appear

## Usage

- **Paste a request** into the request area at the top, or use the **context menu** ("Send to Active Scann3r") from any Burp tool
- Switch between tabs to use Active Scanner, Content Discovery, Param Discovery, or Site Scan
- Configure AI provider in the AI Settings tab for Smart Scan features

## Works alongside Fast Intrud3r

Active Scann3r is designed to work alongside [Fast Intrud3r](https://github.com/ypoc1/burp-intruder-extension). Both extensions can be loaded simultaneously in Burp Suite.

## License

MIT

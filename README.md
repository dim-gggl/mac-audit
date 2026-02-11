# mac-audit

A comprehensive macOS security audit CLI tool.

**mac-audit** performs a deep inspection of your Mac's security posture across six domains: system configuration, network security, applications, privacy & data protection, firewall, and persistence mechanisms. It provides a scored report with actionable recommendations and optional automated remediation.

## Features

- **32 security checks** organized in 6 sections (network, system, applications, privacy, firewall, persistence)
- **Scored results** — each section scored 0-100, weighted overall grade from A+ to F
- **Three scan modes** — full deep scan, section-targeted, or individual check
- **Interactive menu** — guided step-by-step workflow for users who prefer menus over CLI flags
- **Multiple report formats** — rich terminal output, JSON export, standalone HTML report
- **Automated remediation** — proposes fixes for common issues with Apply All / Pick / Skip workflow
- **Lazy sudo** — never requests elevated privileges upfront, only when a specific check needs them
- **Cybersecurity UI** — ASCII art logo, color-coded severity, live progress tracking with spinners

## Requirements

- **macOS** (designed for macOS only)
- **Python** >= 3.13
- **uv** (recommended package manager)

## Installation

```bash
# Clone the repository
git clone https://github.com/dim-gggl/mac-audit.git
cd mac-audit

# Install with uv
uv sync

# Verify installation
uv run mac-audit version
```

## Usage

### Interactive mode (recommended for first-time users)

```bash
uv run mac-audit
```

Launches a guided menu to select scan mode, output format, and review results with remediation options.

### Full deep scan

```bash
uv run mac-audit scan
```

Runs all 32 checks across all 6 sections.

### Section-targeted scan

```bash
uv run mac-audit scan --section system
uv run mac-audit scan --section network
uv run mac-audit scan --section firewall
uv run mac-audit scan --section applications
uv run mac-audit scan --section privacy
uv run mac-audit scan --section persistence
```

### Single check

```bash
uv run mac-audit check system.sip_status
uv run mac-audit check firewall.alf_status
```

### List available checks and sections

```bash
uv run mac-audit list-checks
uv run mac-audit list-sections
```

### Re-render a saved JSON report

```bash
uv run mac-audit report ./mac-audit-reports/mac-audit-report-20250211-143000.json
```

### Output formats

```bash
uv run mac-audit scan -f terminal    # Terminal only (default)
uv run mac-audit scan -f json        # Terminal + JSON file
uv run mac-audit scan -f html        # Terminal + HTML file
uv run mac-audit scan -f all         # Terminal + JSON + HTML
uv run mac-audit scan -o ./reports   # Custom output directory
```

### Global options

```bash
uv run mac-audit --no-color scan     # Disable colored output
uv run mac-audit scan --sudo         # Pre-authorize sudo
uv run mac-audit scan --no-sudo      # Skip all sudo checks
uv run mac-audit scan -v             # Verbose output
uv run mac-audit scan -q             # Quiet mode
```

## Security checks (32 total)

| Section       | Checks | Description |
|---------------|--------|-------------|
| **System**    | 7      | SIP, Gatekeeper, FileVault, auto-updates, screen lock, remote access, firmware |
| **Network**   | 7      | Open ports, active connections, DNS, Wi-Fi encryption, sharing services, VPN, ARP table |
| **Applications** | 5   | Running processes, installed apps, TCC permissions, legacy software, Homebrew audit |
| **Privacy**   | 5      | Exposed credentials, SSH config, browser security, keychain, sensitive file permissions |
| **Firewall**  | 3      | ALF status, stealth mode, packet filter rules |
| **Persistence** | 5    | Launch agents, launch daemons, login items, cron jobs, kernel extensions |

## Scoring

Each section starts at 100 points. Penalties are deducted per failing finding:

| Severity | Penalty |
|----------|---------|
| Critical | -25     |
| High     | -15     |
| Medium   | -8      |
| Low      | -3      |
| Info     | 0       |

**Overall score** is a weighted average: Network (20%), System (25%), Applications (15%), Privacy (15%), Firewall (15%), Persistence (10%).

**Grades**: A+ (95-100), A (85-94), B (70-84), C (55-69), D (40-54), F (0-39).

## Development

```bash
# Install dev dependencies
uv sync --group dev

# Run tests with coverage
uv run -m pytest

# Run tests without coverage
uv run -m pytest --no-cov

# Run a specific test file
uv run -m pytest tests/unit/checks/test_sip_status.py -v
```

## Project structure

```
src/mac_audit/
├── cli.py                  # Click CLI (rich-click)
├── interactive.py          # Interactive menu system
├── core/                   # Models, runner, registry, scoring, sudo
├── scanners/               # Scanner classes (one per section)
├── checks/                 # Individual check implementations
│   ├── network/            # 7 network checks
│   ├── system/             # 7 system checks
│   ├── applications/       # 5 application checks
│   ├── privacy/            # 5 privacy checks
│   ├── firewall/           # 3 firewall checks
│   └── persistence/        # 5 persistence checks
├── remediation/            # Remediation engine, actions, safety
├── reports/                # Terminal, JSON, HTML exporters
├── ui/                     # Theme, logo, spinners, panels, prompts
└── utils/                  # Command runner, plist reader, filesystem, platform
```

## License

MIT

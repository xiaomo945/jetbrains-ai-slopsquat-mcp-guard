# AI SlopSquat & MCP Config Guard for JetBrains IDEs

Stop AI-hallucinated supply-chain attacks (**slopsquatting**) and unsafe **MCP server configurations** across IntelliJ IDEA, PyCharm, WebStorm, GoLand, PhpStorm, Rider, and JetBrains Junie (`2024.1+`, `since-build="241"`). Company card friendly: instant Creem PDF/VAT receipt for 60-second expense reimbursement.

> **100% Local Zero-Upload Scanner + Optional Live Registry & OSV Verification:**
> - **30-Day Starter Pass ($9 one-time for 30 days, 1,000 live checks, no auto-renew)**: [Get $9 Starter Pass via Creem](https://www.creem.io/product/prod_34dKCEf27Tx4xWTisGufUx)
> - **Starter Pro ($19/mo, 1,000 live checks/mo + SARIF CI export)**: [Get Starter Pro via Creem](https://www.creem.io/product/prod_6NCTbAQpNbz0gJk1asA9P1)
> - **Annual Pro Bundle ($49/yr, 10,000 live checks/mo)**: [Get Annual Pro via Creem](https://www.creem.io/product/prod_4jslo9QjLAJehF1jED0zLv)
> - **Privacy Policy**: [tryouraitools.com/privacy](https://tryouraitools.com/privacy)

## Features
- **Local Zero-Upload Static Scanner ($0)**: Audits `package.json`, `requirements.txt`, `pyproject.toml`, `.junie/mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `mcp.json`, and `claude_desktop_config.json`.
- **Catches AI Supply-Chain & MCP Risks**: Damerau-Levenshtein typosquatting of popular npm/PyPI libraries, suspicious AI package suffixes, `*`/`latest` wildcards, plaintext `http://` URLs, hardcoded secrets (`sk-`, `ghp_`, `xoxb-`, `AKIA`, `creem_`, `Bearer`), unpinned `npx -y`/`uvx`, and broad root filesystem mounts (`/`, `C:\`).
- **Explicit Opt-In Live Cloud Check (5 Free/Day)**: Sends package names only (never source code or secrets) to `https://ai-slopsquat-osv-license-guard-mcp-gateway.f76560453.workers.dev/mcp` to check live npm/PyPI 404 existence, `<30d` slopsquat age, and OSV.dev CVEs.
- **1-Step `ch_...` Activation**: Paste your Creem checkout ID into `Tools -> AI SlopSquat & MCP Guard -> Activate $9 Starter Pass` to claim and store your Bearer key in JetBrains `PasswordSafe`.
- **SARIF 2.1.0 & Markdown Export + 60s Manager Expense Note**: Built directly into the `SlopSquat Guard` Tool Window.

## Build & Verify
```bash
gradle test buildPlugin verifyPlugin
```

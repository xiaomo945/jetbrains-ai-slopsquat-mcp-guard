# AI SlopSquat & MCP Config Guard for JetBrains IDEs

Stop AI-hallucinated supply-chain attacks (**slopsquatting**) and unsafe **MCP server configurations** across IntelliJ IDEA, PyCharm, WebStorm, GoLand, PhpStorm, Rider, and JetBrains Junie (`2024.1+`, `since-build="241"`). Company card friendly: instant Creem PDF/VAT receipt for 60-second expense reimbursement.

> **100% Local Zero-Upload Scanner + Optional Live Registry & OSV Verification (2 free calls/day per IP):**
> - **30-Day Solo Pass ($9 one-time for 30 days, 1,000 live calls, zero auto-renew)**: [Get $9 Solo Pass via Creem](https://www.creem.io/product/prod_34dKCEf27Tx4xWTisGufUx)
> - **90-Day Team Pass ($49 one-time for 90 days, up to 5 devs, 15,000 live calls, zero auto-renew)**: [Get $49 Team Pass via Creem](https://www.creem.io/product/prod_1CENIyBiLdpYRZkObnGTce)
> - **Starter Pro ($19/mo, 1,000 live calls/mo + SARIF CI export, cancel anytime)**: [Get Starter Pro via Creem](https://www.creem.io/product/prod_6NCTbAQpNbz0gJk1asA9P1)
> - **Privacy Policy**: [tryouraitools.com/privacy](https://tryouraitools.com/privacy)

## Features
- **Local Zero-Upload Static Scanner ($0)**: Audits `package.json`, `requirements.txt`, `pyproject.toml`, `.junie/mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `mcp.json`, and `claude_desktop_config.json`.
- **Catches AI Supply-Chain & MCP Risks**: Damerau-Levenshtein typosquatting of popular npm/PyPI libraries, suspicious AI package suffixes, `*`/`latest` wildcards, plaintext `http://` URLs, hardcoded secrets (`sk-`, `ghp_`, `xoxb-`, `AKIA`, `creem_`, `Bearer`), unpinned `npx -y`/`uvx`, and broad root filesystem mounts (`/`, `C:\`).
- **Explicit Opt-In Live Cloud Check (2 free calls/day per IP)**: Sends package names and versions only (never source code or secrets) to `https://slopsquat-api.tryouraitools.com/mcp` to check live npm/PyPI 404 existence, `<30d` slopsquat age, and OSV.dev CVEs. Registry and OSV lookups are separate gateway calls shared per IP.
- **1-Step `ch_...` Activation**: Paste your Creem checkout ID into `Tools -> AI SlopSquat & MCP Guard -> Activate Starter / Team Pass` to claim and store your Bearer key in JetBrains `PasswordSafe`.
- **SARIF 2.1.0 & Markdown Export + 60s Manager Expense Note**: Built directly into the `SlopSquat Guard` Tool Window.

## Build & Verify
```bash
gradle test buildPlugin verifyPlugin
```

## Companion IDE Editions

- **VS Code Marketplace**: [Install flyinghippo.ai-slopsquat-mcp-guard](https://marketplace.visualstudio.com/items?itemName=flyinghippo.ai-slopsquat-mcp-guard)
- **Open VSX (Cursor / Windsurf / VSCodium)**: [Install flyinghippo.ai-slopsquat-mcp-guard](https://open-vsx.org/extension/flyinghippo/ai-slopsquat-mcp-guard)

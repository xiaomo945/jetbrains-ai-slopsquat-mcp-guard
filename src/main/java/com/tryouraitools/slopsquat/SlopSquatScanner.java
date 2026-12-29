package com.tryouraitools.slopsquat;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class SlopSquatScanner {

    public static final String STARTER_PASS_9_URL = "https://www.creem.io/product/prod_34dKCEf27Tx4xWTisGufUx";
    public static final String PRO_MONTHLY_19_URL = "https://www.creem.io/product/prod_6NCTbAQpNbz0gJk1asA9P1";
    public static final String TEAM_PASS_49_URL = "https://www.creem.io/product/prod_1CENIyBiLdpYRZkObnGTce";
    public static final String TOOLKIT_URL = "https://tryouraitools.com/tools/vibecheck-rls-claude-audit/?utm_source=jetbrains&utm_medium=marketplace&utm_campaign=exp004_slopsquat";
    public static final String MANAGER_EXPENSE_NOTE =
            "Quick security request: I am using AI SlopSquat & MCP Config Guard in our JetBrains IDE to block AI-hallucinated packages (slopsquatting) and unsafe MCP configs before merge. " +
            "Can I expense the $9 one-time 30d Solo Pass (1,000 live calls, zero auto-renew: " + STARTER_PASS_9_URL + ") or $49 one-time 90d Team Pass (up to 5 devs, 15,000 live calls, zero auto-renew: " + TEAM_PASS_49_URL + ")? " +
            "Instant PDF/VAT receipt via Creem included.";

    private static final List<String> POPULAR_NPM = List.of(
            "lodash", "axios", "express", "react", "next", "zod", "openai", "stripe", "chalk", "dotenv",
            "typescript", "eslint", "prettier", "vitest", "jest", "playwright", "puppeteer", "tailwindcss",
            "webpack", "vite", "prisma", "drizzle-orm", "hono", "fastify", "mongoose", "dayjs"
    );

    private static final List<String> POPULAR_PYPI = List.of(
            "requests", "numpy", "pandas", "fastapi", "uvicorn", "pydantic", "openai", "anthropic",
            "langchain", "pytest", "sqlalchemy", "httpx", "beautifulsoup4", "flask", "django", "boto3",
            "scipy", "scikit-learn", "torch", "transformers", "pillow", "celery", "redis", "pyyaml"
    );

    private static final Set<String> IGNORED_DIRS = Set.of(
            "node_modules", ".git", ".idea", ".gradle", "build", "dist", "target", "out",
            ".venv", "venv", "__pycache__", ".next", ".nuxt", "coverage", ".slopsquat-guard"
    );

    private static final Pattern SUSPICIOUS_AI_SUFFIX = Pattern.compile(
            "-(gpt-helper|ai-utils-pro|auto-wrapper|llm-bridge-ext|fast-helper-ai|ai-sdk-helper)$",
            Pattern.CASE_INSENSITIVE
    );

    private static final Pattern SECRET_VALUE = Pattern.compile(
            "\\b(sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|creem_[A-Za-z0-9_-]{12,}|hmg_live_[A-Za-z0-9]{16,}|Bearer\\s+[A-Za-z0-9._-]{20,})\\b"
    );

    private static final Pattern JSON_KV = Pattern.compile("\"([@a-zA-Z0-9_./-]+)\"\\s*:\\s*\"([^\"]*)\"");
    private static final Pattern REQ_LINE = Pattern.compile("^\\s*([A-Za-z0-9][A-Za-z0-9._-]*)\\s*([=<>!~]{1,2}\\s*[^\\s#;]+)?");
    private static final Pattern PYPROJECT_DEP = Pattern.compile("[\"']([A-Za-z0-9][A-Za-z0-9._-]*)(?:\\[[^\\]]+\\])?\\s*([=<>!~]{1,2}\\s*[^\"'\\s,;]+)?[\"']");
    private static final Pattern HTTP_NON_LOCAL = Pattern.compile("http://(?!(?:localhost|127\\.0\\.0\\.1)(?:[:/\"'\\s]|$))[^\\s\"'<>]+", Pattern.CASE_INSENSITIVE);
    private static final Pattern NPX_UNPINNED = Pattern.compile("\"(?:npx|uvx)\"[^\\]]*\"-y\"[^\\]]*\"([@a-zA-Z0-9_./-]+)\"", Pattern.CASE_INSENSITIVE);
    private static final Pattern BROAD_ROOT_ARG = Pattern.compile("\"(?:/|\\\\\\\\|[A-Za-z]:\\\\\\\\?|~/?)\"");

    private SlopSquatScanner() {}

    public static final class Finding {
        public final String code;
        public final String severity;
        public final String filePath;
        public final int line;
        public final String target;
        public final String detail;

        public Finding(String code, String severity, String filePath, int line, String target, String detail) {
            this.code = code;
            this.severity = severity;
            this.filePath = filePath;
            this.line = line;
            this.target = target;
            this.detail = detail;
        }
    }

    public static final class PackageRef {
        public final String ecosystem;
        public final String name;
        public final String version;
        public final String filePath;
        public final int line;

        public PackageRef(String ecosystem, String name, String version, String filePath, int line) {
            this.ecosystem = ecosystem;
            this.name = name;
            this.version = version;
            this.filePath = filePath;
            this.line = line;
        }
    }

    public static final class ScanResult {
        public final List<String> scannedFiles;
        public final List<Finding> findings;
        public final List<PackageRef> packages;
        public final int criticalCount;
        public final int highCount;
        public final int warnCount;

        public ScanResult(List<String> scannedFiles, List<Finding> findings, List<PackageRef> packages) {
            this.scannedFiles = scannedFiles;
            this.findings = findings;
            this.packages = packages;
            int c = 0, h = 0, w = 0;
            for (Finding f : findings) {
                if ("CRITICAL".equals(f.severity)) c++;
                else if ("HIGH".equals(f.severity)) h++;
                else w++;
            }
            this.criticalCount = c;
            this.highCount = h;
            this.warnCount = w;
        }
    }

    public static boolean isSupportedFile(String relativePath) {
        if (relativePath == null) return false;
        String norm = relativePath.replace('\\', '/').toLowerCase(Locale.ROOT);
        int slash = norm.lastIndexOf('/');
        String base = slash >= 0 ? norm.substring(slash + 1) : norm;
        return base.equals("package.json")
                || base.equals("requirements.txt")
                || base.equals("pyproject.toml")
                || base.equals("mcp.json")
                || base.equals("claude_desktop_config.json")
                || base.endsWith(".mcp.json")
                || norm.endsWith("/.junie/mcp.json")
                || norm.endsWith("/.cursor/mcp.json")
                || norm.endsWith("/.vscode/mcp.json");
    }

    public static int damerauLevenshtein(String a, String b) {
        int m = a.length();
        int n = b.length();
        if (Math.abs(m - n) > 2) return 99;
        int[][] dp = new int[m + 1][n + 1];
        for (int i = 0; i <= m; i++) dp[i][0] = i;
        for (int j = 0; j <= n; j++) dp[0][j] = j;
        for (int i = 1; i <= m; i++) {
            for (int j = 1; j <= n; j++) {
                int cost = a.charAt(i - 1) == b.charAt(j - 1) ? 0 : 1;
                int v = Math.min(Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1), dp[i - 1][j - 1] + cost);
                if (i > 1 && j > 1 && a.charAt(i - 1) == b.charAt(j - 2) && a.charAt(i - 2) == b.charAt(j - 1)) {
                    v = Math.min(v, dp[i - 2][j - 2] + 1);
                }
                dp[i][j] = v;
            }
        }
        return dp[m][n];
    }

    public static String findTyposquatMatch(String pkgName, List<String> popularList) {
        if (pkgName == null) return null;
        String clean = pkgName.trim().toLowerCase(Locale.ROOT);
        if (clean.isEmpty() || clean.startsWith("@") || clean.length() < 4) return null;
        if (popularList.contains(clean)) return null;
        for (String pop : popularList) {
            if (damerauLevenshtein(clean, pop) == 1) {
                return pop;
            }
        }
        return null;
    }

    private static int lineNumberOfOffset(String text, int offset) {
        int line = 1;
        int lim = Math.min(offset, text.length());
        for (int i = 0; i < lim; i++) {
            if (text.charAt(i) == '\n') line++;
        }
        return line;
    }

    private static String extractJsonSection(String text, String sectionKey) {
        int keyIdx = text.indexOf("\"" + sectionKey + "\"");
        if (keyIdx < 0) return null;
        int braceStart = text.indexOf('{', keyIdx);
        if (braceStart < 0) return null;
        int depth = 0;
        for (int i = braceStart; i < text.length(); i++) {
            char ch = text.charAt(i);
            if (ch == '{') depth++;
            else if (ch == '}') {
                depth--;
                if (depth == 0) {
                    return text.substring(braceStart + 1, i);
                }
            }
        }
        return null;
    }

    public static ScanResult scanFileContent(String filePath, String content) {
        String norm = filePath == null ? "unknown" : filePath.replace('\\', '/');
        String lower = norm.toLowerCase(Locale.ROOT);
        String text = content == null ? "" : content;
        List<Finding> findings = new ArrayList<>();
        List<PackageRef> packages = new ArrayList<>();

        if (lower.endsWith("package.json")) {
            scanPackageJson(norm, text, findings, packages);
        } else if (lower.endsWith("requirements.txt")) {
            scanRequirementsTxt(norm, text, findings, packages);
        } else if (lower.endsWith("pyproject.toml")) {
            scanPyprojectToml(norm, text, findings, packages);
        } else if (lower.endsWith("mcp.json") || lower.endsWith("claude_desktop_config.json")) {
            scanMcpConfig(norm, text, findings);
        }

        findings.sort(Comparator.comparingInt(f -> f.line));
        return new ScanResult(List.of(norm), findings, packages);
    }

    private static void scanPackageJson(String filePath, String text, List<Finding> findings, List<PackageRef> packages) {
        for (String sec : List.of("dependencies", "devDependencies", "optionalDependencies")) {
            String block = extractJsonSection(text, sec);
            if (block == null) continue;
            int blockOffset = text.indexOf(block);
            Matcher m = JSON_KV.matcher(block);
            while (m.find()) {
                String name = m.group(1).trim();
                String ver = m.group(2).trim();
                int line = lineNumberOfOffset(text, Math.max(0, blockOffset) + m.start());
                packages.add(new PackageRef("npm", name, ver, filePath, line));
                inspectPackage("npm", name, ver, filePath, line, POPULAR_NPM, findings);
            }
        }
    }

    private static void scanRequirementsTxt(String filePath, String text, List<Finding> findings, List<PackageRef> packages) {
        String[] lines = text.split("\\r?\\n");
        for (int i = 0; i < lines.length; i++) {
            String raw = lines[i].trim();
            if (raw.isEmpty() || raw.startsWith("#") || raw.startsWith("-r") || raw.startsWith("--")) continue;
            if (HTTP_NON_LOCAL.matcher(raw).find()) {
                findings.add(new Finding("INSECURE_HTTP_DEPENDENCY", "CRITICAL", filePath, i + 1, raw,
                        "Insecure plaintext http:// package source in requirements.txt."));
                continue;
            }
            Matcher m = REQ_LINE.matcher(raw);
            if (m.find()) {
                String name = m.group(1).trim();
                String ver = m.group(2) == null ? "" : m.group(2).trim();
                packages.add(new PackageRef("pypi", name, ver, filePath, i + 1));
                inspectPackage("pypi", name, ver, filePath, i + 1, POPULAR_PYPI, findings);
            }
        }
    }

    private static void scanPyprojectToml(String filePath, String text, List<Finding> findings, List<PackageRef> packages) {
        String[] lines = text.split("\\r?\\n");
        boolean inDepsArray = false;
        boolean inPoetryDeps = false;
        for (int i = 0; i < lines.length; i++) {
            String trimmed = lines[i].trim();
            if (trimmed.startsWith("#")) continue;
            if (trimmed.startsWith("[")) {
                inPoetryDeps = trimmed.equalsIgnoreCase("[tool.poetry.dependencies]")
                        || trimmed.equalsIgnoreCase("[tool.poetry.group.dev.dependencies]");
                inDepsArray = false;
                continue;
            }
            if (trimmed.startsWith("dependencies") && trimmed.contains("[")) {
                inDepsArray = true;
            }
            if (inDepsArray) {
                Matcher m = PYPROJECT_DEP.matcher(trimmed);
                while (m.find()) {
                    String name = m.group(1).trim();
                    if (name.equalsIgnoreCase("dependencies")) continue;
                    String ver = m.group(2) == null ? "" : m.group(2).trim();
                    packages.add(new PackageRef("pypi", name, ver, filePath, i + 1));
                    inspectPackage("pypi", name, ver, filePath, i + 1, POPULAR_PYPI, findings);
                }
                if (trimmed.contains("]")) inDepsArray = false;
            } else if (inPoetryDeps && trimmed.contains("=")) {
                String[] parts = trimmed.split("=", 2);
                String name = parts[0].trim().replace("\"", "").replace("'", "");
                String ver = parts[1].trim().replace("\"", "").replace("'", "");
                if (!name.equalsIgnoreCase("python") && !name.isEmpty()) {
                    packages.add(new PackageRef("pypi", name, ver, filePath, i + 1));
                    inspectPackage("pypi", name, ver, filePath, i + 1, POPULAR_PYPI, findings);
                }
            }
        }
    }

    private static void inspectPackage(
            String ecosystem,
            String name,
            String version,
            String filePath,
            int line,
            List<String> popularList,
            List<Finding> findings
    ) {
        String typo = findTyposquatMatch(name, popularList);
        if (typo != null) {
            findings.add(new Finding(
                    "SLOPSQUAT_TYPOSQUAT_RISK",
                    "CRITICAL",
                    filePath,
                    line,
                    name,
                    "Possible AI-hallucinated slopsquatting/typosquatting package '" + name + "' (1 edit from popular " + ecosystem + " package '" + typo + "')."
            ));
        }
        if (SUSPICIOUS_AI_SUFFIX.matcher(name).find()) {
            findings.add(new Finding(
                    "SLOPSQUAT_SUSPICIOUS_PATTERN",
                    "HIGH",
                    filePath,
                    line,
                    name,
                    "Package '" + name + "' matches common AI-hallucinated naming patterns. Verify existence via Live Registry Check."
            ));
        }
        if ("*".equals(version) || "latest".equalsIgnoreCase(version)) {
            findings.add(new Finding(
                    "UNPINNED_WILDCARD_VERSION",
                    "WARN",
                    filePath,
                    line,
                    name + "@" + version,
                    "Unpinned wildcard version ('" + version + "') allows silent supply-chain drift."
            ));
        }
        if (HTTP_NON_LOCAL.matcher(version).find()) {
            findings.add(new Finding(
                    "INSECURE_HTTP_DEPENDENCY",
                    "CRITICAL",
                    filePath,
                    line,
                    name,
                    "Dependency '" + name + "' points to an unencrypted http:// URL."
            ));
        }
    }

    private static void scanMcpConfig(String filePath, String text, List<Finding> findings) {
        Matcher sec = SECRET_VALUE.matcher(text);
        while (sec.find()) {
            int line = lineNumberOfOffset(text, sec.start());
            String val = sec.group(1);
            String masked = val.length() > 8 ? val.substring(0, 6) + "..." : "***";
            findings.add(new Finding(
                    "MCP_HARDCODED_SECRET",
                    "CRITICAL",
                    filePath,
                    line,
                    masked,
                    "Plaintext secret or API token detected in MCP config (" + masked + "). Move secrets to environment variables or JetBrains PasswordSafe."
            ));
        }

        Matcher npx = NPX_UNPINNED.matcher(text);
        while (npx.find()) {
            String pkg = npx.group(1);
            boolean pinned = pkg.lastIndexOf('@') > 0;
            if (!pinned) {
                int line = lineNumberOfOffset(text, npx.start());
                findings.add(new Finding(
                        "MCP_UNPINNED_NPX_EXEC",
                        "HIGH",
                        filePath,
                        line,
                        pkg,
                        "Unpinned npx/uvx -y execution of '" + pkg + "' executes remote code without version lock. Pin an exact @version."
                ));
            }
        }

        Matcher root = BROAD_ROOT_ARG.matcher(text);
        while (root.find()) {
            int line = lineNumberOfOffset(text, root.start());
            findings.add(new Finding(
                    "MCP_BROAD_FILESYSTEM_ROOT",
                    "CRITICAL",
                    filePath,
                    line,
                    root.group(),
                    "Overly broad filesystem root mount (" + root.group() + ") grants MCP server access to the entire drive or home directory."
            ));
        }

        Matcher http = HTTP_NON_LOCAL.matcher(text);
        while (http.find()) {
            int line = lineNumberOfOffset(text, http.start());
            findings.add(new Finding(
                    "MCP_INSECURE_HTTP_TRANSPORT",
                    "HIGH",
                    filePath,
                    line,
                    http.group(),
                    "Non-localhost plaintext http:// MCP endpoint detected (" + http.group() + "). Use HTTPS."
            ));
        }
    }

    public static ScanResult scanWorkspace(Path rootDir) throws IOException {
        List<String> scannedFiles = new ArrayList<>();
        List<Finding> allFindings = new ArrayList<>();
        List<PackageRef> allPackages = new ArrayList<>();
        if (rootDir == null || !Files.exists(rootDir)) {
            return new ScanResult(scannedFiles, allFindings, allPackages);
        }

        Files.walkFileTree(rootDir, new SimpleFileVisitor<>() {
            @Override
            public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) {
                if (!dir.equals(rootDir)) {
                    String name = dir.getFileName().toString();
                    if (IGNORED_DIRS.contains(name)) return FileVisitResult.SKIP_SUBTREE;
                }
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                if (scannedFiles.size() >= 300) return FileVisitResult.TERMINATE;
                String rel = rootDir.relativize(file).toString().replace('\\', '/');
                if (isSupportedFile(rel)) {
                    try {
                        String text = Files.readString(file, StandardCharsets.UTF_8);
                        ScanResult r = scanFileContent(rel, text);
                        scannedFiles.add(rel);
                        allFindings.addAll(r.findings);
                        allPackages.addAll(r.packages);
                    } catch (IOException ignored) {
                        // Skip unreadable files cleanly
                    }
                }
                return FileVisitResult.CONTINUE;
            }
        });

        return new ScanResult(scannedFiles, allFindings, allPackages);
    }

    public static String buildMarkdownReport(ScanResult result) {
        StringBuilder sb = new StringBuilder();
        sb.append("# AI SlopSquat & MCP Config Security Report (JetBrains Edition)\n\n");
        sb.append("- **Scanned Files**: ").append(result.scannedFiles.size()).append("\n");
        sb.append("- **Packages Audited**: ").append(result.packages.size()).append("\n");
        sb.append("- **Findings**: ")
                .append(result.criticalCount).append(" CRITICAL | ")
                .append(result.highCount).append(" HIGH | ")
                .append(result.warnCount).append(" WARN\n\n");
        if (result.findings.isEmpty()) {
            sb.append("No slopsquatting, hardcoded secret, or unsafe MCP config risks detected locally.\n");
        } else {
            sb.append("## Findings\n\n");
            for (Finding f : result.findings) {
                sb.append("- **[").append(f.severity).append("]** `")
                        .append(f.filePath).append(":").append(f.line).append("` `")
                        .append(f.code).append("`: ").append(f.detail).append("\n");
            }
        }
        sb.append("\n---\n");
        sb.append("- **30-Day Solo Pass ($9 one-time, 1,000 live calls, zero auto-renew, instant PDF/VAT receipt)**: ").append(STARTER_PASS_9_URL).append("\n");
        sb.append("- **90-Day Team Pass ($49 one-time, up to 5 devs, 15,000 live calls, zero auto-renew)**: ").append(TEAM_PASS_49_URL).append("\n");
        sb.append("- **Starter Pro ($19/mo, cancel anytime)**: ").append(PRO_MONTHLY_19_URL).append("\n");
        sb.append("- **Web Security Toolkit**: ").append(TOOLKIT_URL).append("\n");
        return sb.toString();
    }

    public static String buildSarifJson(ScanResult result) {
        StringBuilder sb = new StringBuilder();
        sb.append("{\n");
        sb.append("  \"version\": \"2.1.0\",\n");
        sb.append("  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",\n");
        sb.append("  \"runs\": [\n    {\n");
        sb.append("      \"tool\": {\n        \"driver\": {\n");
        sb.append("          \"name\": \"AI SlopSquat & MCP Config Guard\",\n");
        sb.append("          \"informationUri\": \"").append(jsonEscape(TOOLKIT_URL)).append("\"\n");
        sb.append("        }\n      },\n");
        sb.append("      \"results\": [\n");
        for (int i = 0; i < result.findings.size(); i++) {
            Finding f = result.findings.get(i);
            String level = "CRITICAL".equals(f.severity) ? "error" : ("HIGH".equals(f.severity) ? "warning" : "note");
            sb.append("        {\n");
            sb.append("          \"ruleId\": \"").append(jsonEscape(f.code)).append("\",\n");
            sb.append("          \"level\": \"").append(level).append("\",\n");
            sb.append("          \"message\": { \"text\": \"").append(jsonEscape(f.detail)).append("\" },\n");
            sb.append("          \"locations\": [{ \"physicalLocation\": { \"artifactLocation\": { \"uri\": \"")
                    .append(jsonEscape(f.filePath)).append("\" }, \"region\": { \"startLine\": ")
                    .append(Math.max(1, f.line)).append(" } } }]\n");
            sb.append("        }").append(i + 1 < result.findings.size() ? "," : "").append("\n");
        }
        sb.append("      ]\n    }\n  ]\n}\n");
        return sb.toString();
    }

    public static List<PackageRef> deduplicatePackages(List<PackageRef> list, int limit) {
        Set<String> seen = new LinkedHashSet<>();
        List<PackageRef> out = new ArrayList<>();
        for (PackageRef p : list) {
            String key = p.ecosystem + ":" + p.name.toLowerCase(Locale.ROOT);
            if (seen.add(key)) {
                out.add(p);
                if (out.size() >= limit) break;
            }
        }
        return out;
    }

    public static String jsonEscape(String s) {
        if (s == null) return "";
        StringBuilder out = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    if (c < 0x20) out.append(String.format("\\u%04x", (int) c));
                    else out.append(c);
                }
            }
        }
        return out.toString();
    }
}

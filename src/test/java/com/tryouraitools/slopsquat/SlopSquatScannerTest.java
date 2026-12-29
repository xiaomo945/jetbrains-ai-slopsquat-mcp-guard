package com.tryouraitools.slopsquat;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;

class SlopSquatScannerTest {

    @Test
    void detectsSlopsquatTyposquatsInPackageJsonRequirementsAndPyproject() {
        String pkgJson = """
                {
                  "dependencies": {
                    "lodsh": "^4.17.21",
                    "stripe-gpt-helper": "latest",
                    "evil-dep": "http://insecure.example.com/pkg.tgz"
                  }
                }
                """;
        SlopSquatScanner.ScanResult npmRes = SlopSquatScanner.scanFileContent("package.json", pkgJson);
        Set<String> npmCodes = npmRes.findings.stream().map(f -> f.code).collect(Collectors.toSet());
        assertTrue(npmCodes.contains("SLOPSQUAT_TYPOSQUAT_RISK"));
        assertTrue(npmCodes.contains("SLOPSQUAT_SUSPICIOUS_PATTERN"));
        assertTrue(npmCodes.contains("UNPINNED_WILDCARD_VERSION"));
        assertTrue(npmCodes.contains("INSECURE_HTTP_DEPENDENCY"));

        String reqTxt = "reqeusts==2.31.0\nhttp://bad.example.com/wheel.whl\n";
        SlopSquatScanner.ScanResult pyRes = SlopSquatScanner.scanFileContent("requirements.txt", reqTxt);
        Set<String> pyCodes = pyRes.findings.stream().map(f -> f.code).collect(Collectors.toSet());
        assertTrue(pyCodes.contains("SLOPSQUAT_TYPOSQUAT_RISK"));
        assertTrue(pyCodes.contains("INSECURE_HTTP_DEPENDENCY"));

        String pyproject = """
                [project]
                name = "demo"
                dependencies = [
                  "fastapx>=0.115.0",
                  "requests>=2.31.0"
                ]
                """;
        SlopSquatScanner.ScanResult tomlRes = SlopSquatScanner.scanFileContent("pyproject.toml", pyproject);
        assertEquals(1, tomlRes.findings.size());
        assertEquals("SLOPSQUAT_TYPOSQUAT_RISK", tomlRes.findings.get(0).code);
    }

    @Test
    void detectsMcpSecretsUnpinnedNpxRootMountAndInsecureHttpInJunieMcpJson() {
        String mcpJson = """
                {
                  "mcpServers": {
                    "fs": {
                      "command": "npx",
                      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"],
                      "env": {
                        "OPENAI_API_KEY": "sk-proj-testvalue1234567890abcdef",
                        "CREEM_KEY": "creem_live_1234567890abcdef"
                      },
                      "url": "http://remote-mcp.example.com/mcp"
                    }
                  }
                }
                """;
        SlopSquatScanner.ScanResult res = SlopSquatScanner.scanFileContent(".junie/mcp.json", mcpJson);
        Set<String> codes = res.findings.stream().map(f -> f.code).collect(Collectors.toSet());
        assertTrue(codes.contains("MCP_HARDCODED_SECRET"));
        assertTrue(codes.contains("MCP_UNPINNED_NPX_EXEC"));
        assertTrue(codes.contains("MCP_BROAD_FILESYSTEM_ROOT"));
        assertTrue(codes.contains("MCP_INSECURE_HTTP_TRANSPORT"));
    }

    @Test
    void scansWorkspaceAndBuildsValidSarifAndMarkdown(@TempDir Path tempDir) throws Exception {
        Files.writeString(tempDir.resolve("package.json"), "{\"dependencies\":{\"axois\":\"^1.0.0\"}}", StandardCharsets.UTF_8);
        Path junieDir = Files.createDirectories(tempDir.resolve(".junie"));
        Files.writeString(junieDir.resolve("mcp.json"), "{\"mcpServers\":{}}", StandardCharsets.UTF_8);

        SlopSquatScanner.ScanResult res = SlopSquatScanner.scanWorkspace(tempDir);
        assertEquals(2, res.scannedFiles.size());
        assertEquals(1, res.criticalCount);

        String sarif = SlopSquatScanner.buildSarifJson(res);
        assertTrue(sarif.contains("\"version\": \"2.1.0\""));
        assertTrue(sarif.contains("SLOPSQUAT_TYPOSQUAT_RISK"));

        String md = SlopSquatScanner.buildMarkdownReport(res);
        assertTrue(md.contains("prod_34dKCEf27Tx4xWTisGufUx"));
        assertTrue(md.contains("prod_1CENIyBiLdpYRZkObnGTce"));
        assertFalse(md.contains("prod_4jslo9QjLAJehF1jED0zLv"));
        assertFalse(md.toLowerCase().contains("annual pro"));
        assertFalse(md.toLowerCase().contains("useaitools" + ".me"));
    }

    @Test
    void extractsCheckoutIdAndBuildsMinimalMcpBatchPayload() {
        assertEquals("ch_abc123456789", HostedMcpClient.extractCheckoutId("ch_abc123456789"));
        assertEquals("ch_xyz987654321", HostedMcpClient.extractCheckoutId("https://example.com/claim?checkout_id=ch_xyz987654321"));
        assertNull(HostedMcpClient.extractCheckoutId("not-a-checkout-id"));

        String payload = HostedMcpClient.buildRegistryBatchPayload(List.of(
                new SlopSquatScanner.PackageRef("npm", "lodash", "^4.17.21", "package.json", 3),
                new SlopSquatScanner.PackageRef("npm", "lodash", "^4.17.21", "package.json", 4)
        ));
        assertTrue(payload.contains("\"registry-existence-age-batch\""));
        assertTrue(payload.contains("\"lodash\""));
    }
}

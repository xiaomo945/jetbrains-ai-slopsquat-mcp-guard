package com.tryouraitools.slopsquat;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class HostedMcpClient {

    public static final String GATEWAY_MCP_URL = "https://ai-slopsquat-osv-license-guard-mcp-gateway.f76560453.workers.dev/mcp";
    public static final String KEY_CLAIM_API_URL = "https://ai-slopsquat-osv-license-guard-mcp-gateway.f76560453.workers.dev/v1/keys/claim";

    private static final Pattern CHECKOUT_ID_EXACT = Pattern.compile("^ch_[A-Za-z0-9_-]{6,120}$");
    private static final Pattern CHECKOUT_ID_QUERY = Pattern.compile("[?&]checkout_?id=(ch_[A-Za-z0-9_-]{6,120})", Pattern.CASE_INSENSITIVE);
    private static final Pattern CHECKOUT_ID_PATH = Pattern.compile("/(ch_[A-Za-z0-9_-]{6,120})(?:[/?#]|$)");
    private static final Pattern JSON_API_KEY = Pattern.compile("\"apiKey\"\\s*:\\s*\"([^\"]+)\"");
    private static final Pattern JSON_TIER = Pattern.compile("\"tier\"\\s*:\\s*\"([^\"]+)\"");
    private static final Pattern JSON_ERROR = Pattern.compile("\"error\"\\s*:\\s*\"([^\"]+)\"");

    private static final HttpClient HTTP = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(12))
            .build();

    private HostedMcpClient() {}

    public static final class LiveCheckResult {
        public final int statusCode;
        public final boolean quotaExceeded;
        public final String remainingHeader;
        public final String rawBody;

        public LiveCheckResult(int statusCode, boolean quotaExceeded, String remainingHeader, String rawBody) {
            this.statusCode = statusCode;
            this.quotaExceeded = quotaExceeded;
            this.remainingHeader = remainingHeader;
            this.rawBody = rawBody;
        }
    }

    public static final class ClaimResult {
        public final boolean ok;
        public final String apiKey;
        public final String tier;
        public final String errorMessage;

        public ClaimResult(boolean ok, String apiKey, String tier, String errorMessage) {
            this.ok = ok;
            this.apiKey = apiKey;
            this.tier = tier;
            this.errorMessage = errorMessage;
        }
    }

    public static String extractCheckoutId(String rawInput) {
        if (rawInput == null) return null;
        String trimmed = rawInput.trim();
        if (trimmed.isEmpty()) return null;
        if (CHECKOUT_ID_EXACT.matcher(trimmed).matches()) return trimmed;
        Matcher q = CHECKOUT_ID_QUERY.matcher(trimmed);
        if (q.find()) return q.group(1);
        Matcher p = CHECKOUT_ID_PATH.matcher(trimmed);
        if (p.find()) return p.group(1);
        return null;
    }

    public static String buildRegistryBatchPayload(List<SlopSquatScanner.PackageRef> packages) {
        StringBuilder arr = new StringBuilder("[");
        List<SlopSquatScanner.PackageRef> unique = SlopSquatScanner.deduplicatePackages(packages, 50);
        for (int i = 0; i < unique.size(); i++) {
            SlopSquatScanner.PackageRef p = unique.get(i);
            if (i > 0) arr.append(',');
            arr.append("{\"name\":\"").append(SlopSquatScanner.jsonEscape(p.name))
                    .append("\",\"version\":\"").append(SlopSquatScanner.jsonEscape(p.version))
                    .append("\",\"ecosystem\":\"").append(SlopSquatScanner.jsonEscape(p.ecosystem)).append("\"}");
        }
        arr.append("]");
        return "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"registry-existence-age-batch\",\"arguments\":{\"ecosystem\":\"mixed\",\"packages\":" + arr + ",\"minPackageAgeDays\":30}}}";
    }

    public static LiveCheckResult verifyPackagesLive(List<SlopSquatScanner.PackageRef> packages, String bearerKey) throws Exception {
        String payload = buildRegistryBatchPayload(packages);
        HttpRequest.Builder req = HttpRequest.newBuilder()
                .uri(URI.create(GATEWAY_MCP_URL))
                .timeout(Duration.ofSeconds(20))
                .header("Content-Type", "application/json")
                .header("User-Agent", "jetbrains-ai-slopsquat-mcp-guard/1.0.0")
                .POST(HttpRequest.BodyPublishers.ofString(payload));
        if (bearerKey != null && !bearerKey.isBlank()) {
            req.header("Authorization", "Bearer " + bearerKey.trim());
        }
        HttpResponse<String> resp = HTTP.send(req.build(), HttpResponse.BodyHandlers.ofString());
        int code = resp.statusCode();
        String rem = resp.headers().firstValue("x-ratelimit-remaining").orElse("");
        return new LiveCheckResult(code, code == 402 || code == 429, rem, resp.body() == null ? "" : resp.body());
    }

    public static ClaimResult claimKey(String rawCheckoutId) throws Exception {
        String checkoutId = extractCheckoutId(rawCheckoutId);
        if (checkoutId == null) {
            return new ClaimResult(false, null, null, "Invalid Creem checkout ID. Paste a ch_... checkout ID or Bearer key.");
        }
        String body = "{\"checkout_id\":\"" + SlopSquatScanner.jsonEscape(checkoutId) + "\"}";
        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(KEY_CLAIM_API_URL))
                .timeout(Duration.ofSeconds(15))
                .header("Content-Type", "application/json")
                .header("User-Agent", "jetbrains-ai-slopsquat-mcp-guard/1.0.0")
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .build();
        HttpResponse<String> resp = HTTP.send(req, HttpResponse.BodyHandlers.ofString());
        String respBody = resp.body() == null ? "" : resp.body();
        Matcher keyM = JSON_API_KEY.matcher(respBody);
        if (resp.statusCode() == 200 && keyM.find()) {
            Matcher tierM = JSON_TIER.matcher(respBody);
            String tier = tierM.find() ? tierM.group(1) : "starter_pass";
            return new ClaimResult(true, keyM.group(1), tier, null);
        }
        Matcher errM = JSON_ERROR.matcher(respBody);
        String err = errM.find() ? errM.group(1) : ("HTTP_" + resp.statusCode());
        return new ClaimResult(false, null, null, "Activation failed (" + err + ")");
    }
}

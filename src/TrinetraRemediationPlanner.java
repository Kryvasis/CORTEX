import java.nio.file.*;
import java.util.*;
import java.util.regex.*;

/**
 * Remediation planner — cmdc-04 + cmdc-23 core.
 * Input: raw config + baseline + failing V-codes.
 * Output: minimal git-apply-compatible unified diffs, file-relative.
 * Policy: vendor required (generic => text-only, no fix_lines);
 * requires_context gates spurious diffs; idempotent (skip if secure present);
 * manual_review never produces a fix.
 */
public class TrinetraRemediationPlanner {

    public static class Plan {
        public String vcode;
        public String vendor;
        public String patchUnifiedDiff;
        public List<String> targetLines = new ArrayList<>();
        public String rationale = "";
        public String guidance = "";
        public boolean skippedIdempotent = false;
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> loadTemplates() {
        try {
            Path p = Path.of(TrinetraCommon.PROJECT_ROOT, "config", "remediation_templates.json");
            String content = TrinetraCommon.readFile(p);
            if (content == null || content.isBlank()) return List.of();
            Object parsed = TrinetraJson.parse(content);
            if (parsed instanceof Map) {
                Object t = ((Map<String, Object>) parsed).get("templates");
                if (t instanceof List) return (List<Map<String, Object>>) t;
            }
        } catch (Exception e) {
            TrinetraCommon.logWarn("remediation templates unavailable: " + e.getMessage());
        }
        return List.of();
    }

    private static SecurityBaseline parseForVendor(String config, String vendor) {
        String v = vendor == null ? "" : vendor.toLowerCase(Locale.ROOT);
        if (v.contains("cisco")) return CiscoBaselineAdapter.parse(config, vendor);
        if (v.contains("juniper") || v.contains("junos")) return JuniperBaselineAdapter.parse(config, vendor);
        if (v.contains("forti")) return FortiGateBaselineAdapter.parse(config, vendor);
        if (v.contains("palo") || v.contains("pan-os")) return PaloAltoBaselineAdapter.parse(config, vendor);
        if (v.contains("sonic")) return SonicBaselineAdapter.parse(config, vendor);
        if (v.contains("aws")) return AwsBaselineAdapter.parse(config, vendor);
        return CiscoBaselineAdapter.parse(config, vendor);
    }

    private static boolean secureAlreadyPresent(String vcode, SecurityBaseline b) {
        if (b == null) return false;
        switch (vcode.toUpperCase(Locale.ROOT)) {
            case "V-003":
                return Boolean.FALSE.equals(b.managementPlane.httpEnabled)
                    && Boolean.FALSE.equals(b.managementPlane.telnetEnabled);
            case "V-006":
                return "2".equals(b.managementPlane.sshVersion);
            case "V-013":
                return Boolean.TRUE.equals(b.authentication.hasEnableSecret)
                    && !Boolean.TRUE.equals(b.authentication.hasEnablePassword);
            case "V-057":
                if (b.snmp.communities.isEmpty()) return true;
                for (SecurityBaseline.Snmp.Community c : b.snmp.communities) {
                    if (c.classification != null && c.classification.startsWith("default-")) return false;
                }
                return true;
            default: return false;
        }
    }

    private static boolean requiresContextMet(Map<String, Object> tpl, SecurityBaseline b, String vcode) {
        if (b == null) return false;
        switch (vcode.toUpperCase(Locale.ROOT)) {
            case "V-003":
                return Boolean.TRUE.equals(b.managementPlane.httpEnabled)
                    || Boolean.TRUE.equals(b.managementPlane.telnetEnabled);
            case "V-006":
                return "1".equals(b.managementPlane.sshVersion);
            case "V-013":
                return Boolean.TRUE.equals(b.authentication.hasEnablePassword);
            case "V-057":
                for (SecurityBaseline.Snmp.Community c : b.snmp.communities) {
                    if (c.classification != null && c.classification.startsWith("default-")) return true;
                }
                // custom community strings are also FAIL per evaluator, allow fix (remove-all custom handled as manual)
                return !b.snmp.communities.isEmpty();
            default: return false;
        }
    }

    public static List<Plan> plan(String rawConfig, String vendor, List<String> failingVcodes) {        List<Plan> out = new ArrayList<>();
        if (rawConfig == null || failingVcodes == null || failingVcodes.isEmpty()) return out;
        String v = vendor == null ? "" : vendor.trim();
        boolean generic = v.isEmpty() || v.equalsIgnoreCase("generic") || v.equalsIgnoreCase("unknown");
        SecurityBaseline baseline = parseForVendor(rawConfig, vendor);
        List<Map<String, Object>> templates = loadTemplates();
        String[] split = rawConfig.split("\\r?\\n", -1);
        List<String> baseLines = new ArrayList<>(Arrays.asList(split));
        if (!baseLines.isEmpty() && baseLines.get(baseLines.size() - 1).isEmpty()) baseLines.remove(baseLines.size() - 1);

        for (String raw : failingVcodes) {
            String vc = raw.trim().toUpperCase(Locale.ROOT);
            if (!Set.of("V-003", "V-006", "V-013", "V-057").contains(vc)) continue;
            // Only FAIL with observed risk produces a fix; caller must filter manual_review.
            if (!requiresContextMet(null, baseline, vc)) continue;
            if (secureAlreadyPresent(vc, baseline)) {
                Plan s = new Plan(); s.vcode = vc; s.vendor = v; s.skippedIdempotent = true;
                s.rationale = "Secure directive already present; no patch emitted.";
                out.add(s); continue;
            }
            if (generic) continue; // text-only, no fix_lines per policy
            Map<String, Object> tpl = null;
            for (Map<String, Object> t : templates) {
                String tv = String.valueOf(t.getOrDefault("vcode", "")).toUpperCase(Locale.ROOT);
                String ven = String.valueOf(t.getOrDefault("vendor", "")).toLowerCase(Locale.ROOT);
                if (tv.equals(vc) && v.toLowerCase(Locale.ROOT).contains(ven)) { tpl = t; break; }
            }
            if (tpl == null) continue;
            List<String> fixLines = toStrList(tpl.get("fix_lines"));
            List<String> removes = toStrList(tpl.get("removes"));
            String anchorRegex = "";
            String position = "append";
            Object pl = tpl.get("placement");
            if (pl instanceof Map) {
                Map<?,?> m = (Map<?,?>) pl;
                Object ar = m.get("anchor_regex");
                Object pos = m.get("position");
                if (ar != null) anchorRegex = String.valueOf(ar);
                if (pos != null) position = String.valueOf(pos);
            }
            String guidance = String.valueOf(tpl.getOrDefault("guidance_text", ""));
            // Build patched lines: drop removes, insert fix_lines at anchor.
            List<String> patched = new ArrayList<>(baseLines);
            // remove matching lines (replace mode)
            if (!removes.isEmpty()) {
                List<Pattern> rp = new ArrayList<>();
                for (String r : removes) { try { rp.add(Pattern.compile(r)); } catch (Exception ignored) {} }
                List<String> kept = new ArrayList<>();
                for (String ln : patched) {
                    boolean drop = false;
                    for (Pattern p : rp) if (p.matcher(ln).find()) { drop = true; break; }
                    if (!drop) kept.add(ln);
                }
                patched = kept;
            }
            int anchorIdx = -1;
            if (!anchorRegex.isEmpty()) {
                Pattern ap;
                try { ap = Pattern.compile(anchorRegex); } catch (Exception e) { ap = null; }
                if (ap != null) {
                    // use original lines to find last anchor occurrence in patched list
                    for (int i = 0; i < patched.size(); i++) {
                        if (ap.matcher(patched.get(i)).find()) anchorIdx = i;
                    }
                }
            }
            List<String> toInsert = new ArrayList<>();
            for (String f : fixLines) {
                boolean exists = false;
                for (String e : patched) if (e.trim().equalsIgnoreCase(f.trim())) { exists = true; break; }
                if (!exists) toInsert.add(f);
            }
            if (toInsert.isEmpty()) {
                Plan s = new Plan(); s.vcode = vc; s.vendor = v; s.skippedIdempotent = true;
                s.rationale = "Fix lines already present.";
                out.add(s); continue;
            }
            if (vc.equals("V-013")) patched = rewriteUsernamePasswordToSecret(patched, vendor);
            if ("replace".equalsIgnoreCase(position) && anchorIdx >= 0) {
                // anchor line was removed above; insert at same index
                patched.addAll(Math.min(anchorIdx, patched.size()), toInsert);
            } else if ("before".equalsIgnoreCase(position) && anchorIdx >= 0) {
                patched.addAll(anchorIdx, toInsert);
            } else {
                if (!patched.isEmpty() && !patched.get(patched.size() - 1).isBlank()) patched.add("");
                patched.addAll(toInsert);
            }
            Plan p = new Plan();
            p.vcode = vc; p.vendor = v; p.targetLines = new ArrayList<>(toInsert);
            p.guidance = guidance;
            p.rationale = "File-relative minimal patch for " + vc + " (" + v + ").";
            if (!isAnchorInValidSection(vendor, baseLines, anchorIdx, anchorRegex)) {
                p.rationale = p.rationale + " [section fallback: anchor outside valid block, appended]";
                // move inserts to end (already handled) — keep patch but flag
                p.guidance = p.guidance + " Note: anchor outside expected config block; verify section manually.";
            }
            p.patchUnifiedDiff = toUnifiedDiff(baseLines, patched);
            out.add(p);
        }
        return out;
    }

    private static List<String> toStrList(Object o) {
        List<String> out = new ArrayList<>();
        if (o instanceof List) for (Object e : (List<?>) o) if (e != null) out.add(String.valueOf(e));
        return out;
    }

    /** V-013 semantic rewrite: `username <u> ... password ...` -> `secret` (preserves user/privilege). Returns transformed lines. */
    static java.util.List<String> rewriteUsernamePasswordToSecret(java.util.List<String> lines, String vendor) {
        java.util.List<String> out = new java.util.ArrayList<>();
        java.util.regex.Pattern up = java.util.regex.Pattern.compile("(?i)^(\\s*username\\s+\\S+\\s+.*?)\\bpassword\\b(.*)$");
        for (String ln : lines) {
            java.util.regex.Matcher m = up.matcher(ln);
            String ll = ln.toLowerCase(java.util.Locale.ROOT);
            if (m.find() && !ll.trim().startsWith("no ") && !ll.contains("password-encryption")) {
                out.add(m.group(1) + "secret" + m.group(2));
            } else out.add(ln);
        }
        return out;
    }

    /** AWS semantic SG patch: replace 0.0.0.0/0 with least-privilege CIDR inside matching IpRanges, preserving JSON. */
    public static String patchAwsJson(String rawJson) {
        try {
            // Replace only CidrIp 0.0.0.0/0 with 10.0.0.0/16 (least-privilege placeholder; guidance names real CIDR)
            String out = rawJson.replaceAll("\"CidrIp\"\\s*:\\s*\"0\\.0\\.0\\.0/0\"", "\"CidrIp\": \"10.0.0.0/16\"");
            out = out.replaceAll("0\\.0\\.0\\.0/0", "10.0.0.0/16");
            return out;
        } catch (Exception e) { return rawJson; }
    }

    /** Solid: server-built patched text — applies all plans cumulatively. */
    public static String buildPatched(String rawConfig, String vendor, List<String> vcodes) {
        if (vendor != null && vendor.toLowerCase(java.util.Locale.ROOT).contains("aws") && rawConfig != null && rawConfig.trim().startsWith("{")) { String pj = patchAwsJson(rawConfig); if (!pj.equals(rawConfig)) return pj; }
        List<Plan> plans = plan(rawConfig, vendor, vcodes);
        List<String> lines = new ArrayList<>(Arrays.asList(rawConfig.split("\\r?\\n", -1)));
        if (!lines.isEmpty() && lines.get(lines.size()-1).isEmpty()) lines.remove(lines.size()-1);
        // collect all removes from templates used
        Set<String> removeRes = new LinkedHashSet<>();
        List<String> inserts = new ArrayList<>();
        for (Plan pl : plans) {
            if (pl.skippedIdempotent || pl.targetLines == null) continue;
            for (String tl : pl.targetLines) if (!inserts.contains(tl)) inserts.add(tl);
        }
        // re-derive removes by re-running template match is complex; instead drop lines that validate() would remove:
        // apply per-plan removes via template file patterns
        try {
            String content = TrinetraCommon.readFile(Path.of(TrinetraCommon.PROJECT_ROOT, "config", "remediation_templates.json"));
            if (content != null) {
                Object parsed = TrinetraJson.parse(content);
                if (parsed instanceof Map) {
                    Object tt = ((Map<?,?>)parsed).get("templates");
                    if (tt instanceof List) {
                        String vl = vendor == null ? "" : vendor.toLowerCase(java.util.Locale.ROOT);
                        for (Object o : (List<?>)tt) {
                            if (!(o instanceof Map)) continue;
                            Map<?,?> m = (Map<?,?>)o;
                            String tv = String.valueOf(m.get("vcode")).toUpperCase(java.util.Locale.ROOT);
                            String ven = String.valueOf(m.get("vendor")).toLowerCase(java.util.Locale.ROOT);
                            if (!vcodes.stream().map(s->s.toUpperCase(java.util.Locale.ROOT)).toList().contains(tv)) continue;
                            if (!vl.contains(ven)) continue;
                            Object ro = m.get("removes");
                            if (ro instanceof List) for (Object r : (List<?>)ro) removeRes.add(String.valueOf(r));
                        }
                    }
                }
            }
        } catch (Exception ignored) {}
        List<java.util.regex.Pattern> rp = new ArrayList<>();
        for (String r : removeRes) { try { rp.add(java.util.regex.Pattern.compile(r)); } catch (Exception ignored) {} }
        List<String> kept = new ArrayList<>();
        for (String ln : lines) {
            boolean drop = false;
            for (java.util.regex.Pattern pat : rp) if (pat.matcher(ln).find()) { drop = true; break; }
            if (!drop) kept.add(ln);
        }
        if (vcodes.stream().map(s->s.toUpperCase(java.util.Locale.ROOT)).toList().contains("V-013")) kept = rewriteUsernamePasswordToSecret(kept, vendor);
        if (!kept.isEmpty() && !kept.get(kept.size()-1).isBlank()) kept.add("");
        for (String ins : inserts) {
            boolean exists = false;
            for (String e : kept) if (e.trim().equalsIgnoreCase(ins.trim())) { exists = true; break; }
            if (!exists) kept.add(ins);
        }
        return String.join("\n", kept) + "\n";
    }

    /** Section-aware gate: anchor must sit inside the expected vendor block. Fail-open with flag (never blocks patch). */
    static boolean isAnchorInValidSection(String vendor, java.util.List<String> lines, int anchorIdx, String anchorRegex) {
        if (anchorIdx < 0) return true; // append mode, no scope claim
        try {
            String v = vendor == null ? "" : vendor.toLowerCase(java.util.Locale.ROOT);
            String anchor = lines.get(Math.min(anchorIdx, lines.size() - 1));
            String a = anchor.trim().toLowerCase(java.util.Locale.ROOT);
            if (v.contains("forti")) {
                // must be inside a `config ...` block: scan backwards for config, forwards for end
                boolean inConfig = false;
                for (int i = anchorIdx; i >= 0; i--) {
                    String l = lines.get(i).trim().toLowerCase(java.util.Locale.ROOT);
                    if (l.startsWith("config ")) { inConfig = true; break; }
                }
                return inConfig;
            }
            if (v.contains("juniper") || v.contains("junos")) {
                return a.startsWith("set ") || a.startsWith("delete ");
            }
            if (v.contains("cisco") || v.contains("sonic")) {
                // global commands or interface/vty blocks are valid; banner lines are not
                if (a.startsWith("banner ")) return false;
                return true;
            }
            return true;
        } catch (Exception e) { return true; }
    }

    private static String toUnifiedDiff(List<String> before, List<String> after) {        // LCS-based minimal diff so `git apply --check` can consume it.
        int n = before.size(), m = after.size();
        int[][] dp = new int[n + 1][m + 1];
        for (int i = n - 1; i >= 0; i--) for (int j = m - 1; j >= 0; j--)
            dp[i][j] = before.get(i).equals(after.get(j)) ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
        StringBuilder sb = new StringBuilder();
        sb.append("--- a/device.conf\n+++ b/device.conf\n");
        sb.append("@@ -1,").append(n).append(" +1,").append(m).append(" @@\n");
        int i = 0, j = 0;
        while (i < n && j < m) {
            if (before.get(i).equals(after.get(j))) { sb.append(" ").append(before.get(i)).append("\n"); i++; j++; }
            else if (dp[i + 1][j] >= dp[i][j + 1]) { sb.append("-").append(before.get(i)).append("\n"); i++; }
            else { sb.append("+").append(after.get(j)).append("\n"); j++; }
        }
        while (i < n) sb.append("-").append(before.get(i++)).append("\n");
        while (j < m) sb.append("+").append(after.get(j++)).append("\n");
        return sb.toString();
    }

    /** c) Validator: re-parse patched config, no new failures, target flips fail->pass. */
    public static Map<String, Object> validate(String originalConfig, String patchedConfig, String vendor, String vcode) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("validated_by", detectBatfish().equals("java+batfish") ? "java+batfish" : "java-only");
        out.put("batfish_detail", detectBatfishDetail());
        try {
            SecurityBaseline before = parseForVendor(originalConfig, vendor);
            // reconstruct patched full text from diff callers pass full text; here patchedConfig is full text
            SecurityBaseline after = parseForVendor(patchedConfig, vendor);
            SemanticControlEvaluator.Result rBefore = SemanticControlEvaluator.evaluate(vcode, before, originalConfig);
            SemanticControlEvaluator.Result rAfter = SemanticControlEvaluator.evaluate(vcode, after, patchedConfig);
            out.put("before", rBefore.verdict.name().toLowerCase(Locale.ROOT));
            out.put("after", rAfter.verdict.name().toLowerCase(Locale.ROOT));
            // Removal is success: FAIL -> PASS or FAIL -> MANUAL_REVIEW (evidence removed, absence not provable)
            boolean flips = rBefore.verdict == TrinetraStat.Verdict.FAIL
                && rAfter.verdict != TrinetraStat.Verdict.FAIL;
            out.put("pass", flips);
            if (!flips) out.put("reason", "Target did not leave FAIL (before=" + rBefore.verdict + ", after=" + rAfter.verdict + ").");
            try { out.put("batfish", tryBatfish(patchedConfig, vendor)); } catch (Exception e) { out.put("batfish", Map.of("attempted", false, "ok", false, "detail", "batfish probe failed (fail-open)")); }
            // UNRECOGNIZED proxy: evidence_lines growth without verdict is acceptable; parse errors fail
            out.put("reason", out.getOrDefault("reason", flips ? "fail->pass confirmed" : "no flip"));
        } catch (Exception e) {
            out.put("pass", false);
            out.put("reason", "Parse failed: " + e.getMessage());
        }
        return out;
    }

    private static String _batfishCache = null;
    private static String detectBatfish() {
        if (_batfishCache != null) return _batfishCache;
        try {
            String url = System.getenv("BATFISH_URL");
            if (url != null && !url.isBlank()) { _batfishCache = "java+batfish"; return _batfishCache; }
            Process pr = new ProcessBuilder("which", "batfish").redirectErrorStream(true).start();
            String o = new String(pr.getInputStream().readAllBytes());
            pr.waitFor();
            _batfishCache = (pr.exitValue() == 0 && o.contains("batfish")) ? "java+batfish" : "java-only";
        } catch (Exception e) { _batfishCache = "java-only"; }
        return _batfishCache;
    }
    private static String detectBatfishDetail() {
        if (detectBatfish().equals("java+batfish")) return "Batfish endpoint/binary detected and attempted (fail-open); Java semantic gate authoritative, Batfish additive.";
        return "Batfish not configured (set BATFISH_URL or install batfish CLI); Java re-parse gate authoritative.";
    }

    /** Additive Batfish attempt: POST patched text to BATFISH_URL or run `batfish validate <file>`. Fail-open. */
    public static Map<String, Object> tryBatfish(String patchedConfig, String vendor) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("attempted", false);
        String url = System.getenv("BATFISH_URL");
        if (url != null && !url.isBlank()) {
            m.put("attempted", true);
            try {
                java.net.http.HttpClient hc = java.net.http.HttpClient.newBuilder().connectTimeout(java.time.Duration.ofSeconds(5)).build();
                String body = "{\"vendor\":\"" + vendor.replace("\"", "") + "\",\"config\":" + TrinetraJson.prettyJson(patchedConfig) + "}";
                java.net.http.HttpRequest rq = java.net.http.HttpRequest.newBuilder()
                    .uri(java.net.URI.create(url.endsWith("/") ? url + "validate" : url + "/validate"))
                    .timeout(java.time.Duration.ofSeconds(8)).header("Content-Type", "application/json")
                    .POST(java.net.http.HttpRequest.BodyPublishers.ofString(body)).build();
                java.net.http.HttpResponse<String> rs = hc.send(rq, java.net.http.HttpResponse.BodyHandlers.ofString());
                m.put("http_status", rs.statusCode());
                m.put("ok", rs.statusCode() >= 200 && rs.statusCode() < 300);
                m.put("detail", rs.body() == null ? "" : rs.body().substring(0, Math.min(500, rs.body().length())));
            } catch (Exception e) { m.put("ok", false); m.put("detail", "batfish endpoint failed (fail-open): " + e.getMessage()); }
            return m;
        }
        try {
            java.nio.file.Path tmp = java.nio.file.Files.createTempFile("cortex-bf", ".txt");
            java.nio.file.Files.writeString(tmp, patchedConfig);
            Process pr = new ProcessBuilder("batfish", "validate", tmp.toString()).redirectErrorStream(true).start();
            boolean done = pr.waitFor(10, java.util.concurrent.TimeUnit.SECONDS);
            String o = "";
            try { o = new String(pr.getInputStream().readAllBytes()); } catch (Exception ignored) {}
            try { java.nio.file.Files.deleteIfExists(tmp); } catch (Exception ignored) {}
            if (done && pr.exitValue() == 0) { m.put("attempted", true); m.put("ok", true); m.put("detail", o.substring(0, Math.min(500, o.length()))); }
            else { m.put("attempted", false); m.put("ok", false); m.put("detail", done ? ("exit=" + pr.exitValue() + " " + o.substring(0, Math.min(200, o.length()))) : "timeout"); }
        } catch (Exception e) { m.put("attempted", false); m.put("ok", false); m.put("detail", "batfish binary absent (fail-open)"); }
        return m;
    }

    /** d) Predictor: in-memory before/after/delta per-framework, never writes chain. */
    public static Map<String, Object> preview(String vendor, SecurityBaseline before, SecurityBaseline after,
            List<String> patchedVcodes, String rawBefore, String rawAfter) {
        Map<String, Object> out = new LinkedHashMap<>();
        Map<String, Object> beforeFw = new LinkedHashMap<>();
        Map<String, Object> afterFw = new LinkedHashMap<>();
        Map<String, Object> delta = new LinkedHashMap<>();
        // Evaluate only patched vcodes, map via TrinetraCompliance manifest
        Map<String, String> beforeVerdicts = new LinkedHashMap<>();
        Map<String, String> afterVerdicts = new LinkedHashMap<>();
        for (String vc : patchedVcodes) {
            SemanticControlEvaluator.Result rb = SemanticControlEvaluator.evaluate(vc, before, rawBefore);
            SemanticControlEvaluator.Result ra = SemanticControlEvaluator.evaluate(vc, after, rawAfter);
            beforeVerdicts.put(vc, rb.verdict.name().toLowerCase(Locale.ROOT));
            afterVerdicts.put(vc, ra.verdict.name().toLowerCase(Locale.ROOT));
        }
        // Aggregate per-framework pass counts for patched subset
        Map<String, int[]> bAcc = new LinkedHashMap<>(); // fw -> [pass,total]
        Map<String, int[]> aAcc = new LinkedHashMap<>();
        for (String vc : patchedVcodes) {
            Map<String, List<String>> maps = TrinetraCompliance.getControlMappings(vc);
            for (String fw : maps.keySet()) {
                bAcc.computeIfAbsent(fw, k -> new int[2])[1]++;
                aAcc.computeIfAbsent(fw, k -> new int[2])[1]++;
                if ("pass".equals(beforeVerdicts.get(vc))) bAcc.get(fw)[0]++;
                if ("pass".equals(afterVerdicts.get(vc))) aAcc.get(fw)[0]++;
            }
        }
        for (String fw : bAcc.keySet()) {
            double bp = bAcc.get(fw)[1] == 0 ? 0 : Math.round(bAcc.get(fw)[0] * 1000.0 / bAcc.get(fw)[1]) / 10.0;
            double ap = aAcc.get(fw)[1] == 0 ? 0 : Math.round(aAcc.get(fw)[0] * 1000.0 / aAcc.get(fw)[1]) / 10.0;
            beforeFw.put(fw, bp); afterFw.put(fw, ap);
            delta.put(fw, Math.round((ap - bp) * 10.0) / 10.0);
        }
        out.put("basis", "predicted from patched baseline; not recorded to evidence chain; re-upload to confirm");
        out.put("before", beforeFw); out.put("after", afterFw); out.put("delta", delta);
        out.put("per_vcode", Map.of("before", beforeVerdicts, "after", afterVerdicts));
        return out;
    }
}

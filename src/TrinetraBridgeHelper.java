import java.nio.file.*;
import java.util.*;

/**
 * Bridge helper — minimal Java entry for Flask bridge.
 * Provides:
 *   status <session>        -> JSON with chain verification + session metadata
 *   set-vendor <session> <device_id> <vendor> -> sets device_vendors mapping
 *
 * Keeps Java as source of truth; Python only shells out.
 */
public class TrinetraBridgeHelper {
    public static void main(String[] args) {
        if (args.length == 0) {
            System.err.println("Usage: TrinetraBridgeHelper <status|set-vendor|ingest-config|get-unrecognized> ...");
            System.exit(1);
        }
        String cmd = args[0];
        try {
            switch (cmd) {
                case "status":
                    handleStatus(args);
                    break;
                case "remove-device":
                case "restore-device":
                    if (args.length != 3 || !args[1].matches("[A-Za-z0-9_-]{1,64}")
                        || !args[2].matches("[A-Za-z0-9._-]{1,128}"))
                        throw new IllegalArgumentException("Invalid session or device identifier");
                    if (!TrinetraSession.setDeviceRemoved(args[1], args[2], cmd.equals("remove-device"))) {
                        System.err.println("Session or device not found");
                        System.exit(2);
                    }
                    System.out.println("{\"status\":\"ok\"}");
                    break;
                case "set-vendor":
                    handleSetVendor(args);
                    break;
                case "ingest-config":
                    handleIngestConfig(args);
                    break;
                case "get-unrecognized":
                    handleGetUnrecognized(args);
                    break;
                case "device-audit-report":
                    handleDeviceAuditReport(args);
                    break;
                case "nlp-suggest":
                    handleNlpSuggest(args);
                    break;
                case "remediation-plan":
                    handleRemediationPlan(args);
                    break;
                case "remediation-preview":
                    handleRemediationPreview(args);
                    break;
                case "topology":
                    handleTopology(args);
                    break;
                case "remediation-apply":
                    handleRemediationApply(args);
                    break;
                case "remediation-plan-stored":
                    handleRemediationPlanStored(args);
                    break;
                default:
                    System.err.println("Unknown command: " + cmd);
                    System.exit(1);
            }
        } catch (Exception e) {
            System.err.println("Bridge helper error: " + e.getMessage());
            e.printStackTrace();
            System.exit(1);
        }
    }

    private static void handleStatus(String[] args) {
        if (args.length < 2) {
            System.err.println("Usage: TrinetraBridgeHelper status <session>");
            System.exit(1);
        }
        String session = args[1];
        String sanitized = TrinetraCommon.sanitizeName(session);

        // Verify session exists
        Map<String, Object> sess = TrinetraSession.loadSession(sanitized);
        if (sess == null || sess.isEmpty()) {
            System.err.println("Session not found: " + session);
            System.exit(2);
        }

        // Chain verification
        TrinetraSession.ChainVerifyResult chain = TrinetraSession.verifyChain(sanitized);
        TrinetraSession.ChainVerifyResult global = TrinetraSession.verifyGlobalChain();

        // Session metadata
        String target = TrinetraCommon.getString(sess, "target", "unknown");
        String createdAt = TrinetraCommon.getString(sess, "created_at", "");
        String updatedAt = TrinetraCommon.getString(sess, "updated_at", "");
        String status = TrinetraCommon.getString(sess, "status", "unknown");

        // Brain state
        Map<String, Object> brainState = TrinetraCommon.readJsonFile(TrinetraCommon.sessionBrainState(sanitized));
        List<Map<String, Object>> nr = TrinetraSession.getNormalizedResults(sanitized);
        String chainHash = TrinetraSession.getLatestChainHash(sanitized);
        Map<String, String> deviceVendors = TrinetraSession.getAllDeviceVendors(sanitized);

        // Build response
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("session_name", sanitized);
        out.put("original_session_name", session);
        out.put("target", target);
        out.put("status", status);
        out.put("created_at", createdAt);
        out.put("updated_at", updatedAt);
        out.put("chain", Map.of(
            "intact", chain.intact,
            "brokenAtIndex", chain.brokenAtIndex,
            "detail", chain.detail,
            "linkCount", nr.size(),
            "latestHash", chainHash != null ? chainHash : ""
        ));
        out.put("global_chain", Map.of(
            "intact", global.intact,
            "detail", global.detail
        ));
        out.put("normalized_results_count", nr.size());
        out.put("device_vendors", deviceVendors);
        out.put("device_ingestion", TrinetraSession.getAllDeviceIngestion(sanitized));
        out.put("device_details", TrinetraSession.getAllDeviceDetails(sanitized));
        Map<String, SecurityBaseline> baselines = TrinetraSession.getAllDeviceBaselines(sanitized);
        Map<String, Object> baselineMaps = new LinkedHashMap<>();
        for (Map.Entry<String, SecurityBaseline> e : baselines.entrySet()) baselineMaps.put(e.getKey(), e.getValue().toMap());
        out.put("device_baselines", baselineMaps);
        out.put("unrecognized_by_device", TrinetraSession.getAllUnrecognizedLines(sanitized));
        out.put("evidence_count", TrinetraEvidence.count(sanitized));
        out.put("evidence_json", "evidence_" + sanitized + ".json");
        out.put("evidence_md", "evidence_" + sanitized + ".md");
        out.put("brain_state_exists", !brainState.isEmpty());
        if (!brainState.isEmpty()) {
            out.put("brain_state_last_updated", TrinetraCommon.getString(brainState, "last_updated", ""));
            out.put("brain_state_state", TrinetraCommon.getString(brainState, "state", ""));
        }
        // Validation
        List<String> sessErrors = TrinetraSession.validateSession(sanitized);
        List<String> brainErrors = TrinetraSession.validateBrainState(sanitized);
        out.put("validation", Map.of(
            "session_errors", sessErrors,
            "brain_state_errors", brainErrors,
            "valid", sessErrors.isEmpty() && brainErrors.isEmpty()
        ));

        System.out.println(TrinetraJson.prettyJson(out));
    }

    private static void handleSetVendor(String[] args) {
        if (args.length < 4) {
            System.err.println("Usage: TrinetraBridgeHelper set-vendor <session> <device_id> <vendor>");
            System.exit(1);
        }
        String session = args[1];
        String deviceId = args[2];
        String vendor = args[3];
        boolean ok = TrinetraSession.setDeviceVendor(session, deviceId, vendor);
        if (!ok) {
            System.err.println("Failed to set device vendor for session " + session);
            System.exit(1);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("session", TrinetraCommon.sanitizeName(session));
        out.put("device_id", deviceId);
        out.put("vendor", vendor);
        out.put("status", "ok");
        System.out.println(TrinetraJson.prettyJson(out));
    }

    private static void handleIngestConfig(String[] args) {
        if (args.length < 5) {
            System.err.println("Usage: TrinetraBridgeHelper ingest-config <session> <device_id> <vendor> <config_file_path> [serial] [hardware_model] [os_version] [ingestion_method]");
            System.exit(1);
        }
        String session = args[1];
        String deviceId = args[2];
        String vendor = args[3];
        String configPath = args[4];
        String serialNumber = args.length > 5 ? args[5] : null;
        String hardwareModel = args.length > 6 ? args[6] : null;
        String osVersion = args.length > 7 ? args[7] : null;
        String ingestionMethod = args.length > 8 ? args[8] : "config_upload";
        // Decode "_" placeholder used for empty optional fields
        if ("_".equals(serialNumber)) serialNumber = "";
        if ("_".equals(hardwareModel)) hardwareModel = "";
        if ("_".equals(osVersion)) osVersion = "";
        if (ingestionMethod == null || ingestionMethod.isBlank() || "_".equals(ingestionMethod)) {
            ingestionMethod = "config_upload";
        }
        String configContent = TrinetraCommon.readFileIfExists(Path.of(configPath));
        if (configContent == null) {
            System.err.println("Config file not found: " + configPath);
            System.exit(1);
        }
        // Defense in depth: reject HTML/web documents before ingestion (mirrors bridge/config_validation)
        if (looksLikeHtml(configContent)) {
            System.err.println("Webpages are not device configurations. This is a webpage, not a device configuration. Use Website analysis for public URLs, or provide a real device configuration export.");
            System.exit(2);
        }
        // Additional config sanity: reject content that is overwhelmingly non-config (e.g. JS error pages)
        if (!isPlausibleConfig(configContent)) {
            System.err.println("Fetched content does not appear to be a device configuration — check the target and try again.");
            System.exit(2);
        }
        String filename = Path.of(configPath).getFileName().toString();
        TrinetraConfigIngestor.IngestResult result = TrinetraConfigIngestor.ingest(
            session, deviceId, vendor, configContent, filename,
            serialNumber, hardwareModel, osVersion, ingestionMethod);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("session", TrinetraCommon.sanitizeName(session));
        out.put("assessment_id", result.assessmentId);
        out.put("device_id", result.deviceId);
        out.put("vendor", result.vendor);
        out.put("ingestion_method", result.ingestionMethod);
        out.put("total_checks", result.totalChecks);
        out.put("passed", result.passed);
        out.put("failed", result.failed);
        out.put("unrecognized_lines", result.unrecognizedLines);
        out.put("unrecognized_count", result.unrecognizedLines.size());
        out.put("status", "ok");
        System.out.println(TrinetraJson.prettyJson(out));
    }

    private static void handleGetUnrecognized(String[] args) {
        if (args.length < 2) {
            System.err.println("Usage: TrinetraBridgeHelper get-unrecognized <session> [device_id]");
            System.exit(1);
        }
        String session = args[1];
        String sanitized = TrinetraCommon.sanitizeName(session);
        Map<String, Object> sess = TrinetraSession.loadSession(sanitized);
        if (sess == null || sess.isEmpty()) {
            System.err.println("Session not found: " + session);
            System.exit(2);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("session", sanitized);
        if (args.length >= 3) {
            String deviceId = args[2];
            List<String> lines = TrinetraSession.getRemovedDevices(sanitized).contains(deviceId)
                ? List.of() : TrinetraSession.getUnrecognizedLines(sanitized, deviceId);
            out.put("device_id", deviceId);
            out.put("unrecognized_lines", lines);
            out.put("count", lines.size());
        } else {
            Map<String, List<String>> all = new LinkedHashMap<>(TrinetraSession.getAllUnrecognizedLines(sanitized));
            TrinetraSession.getRemovedDevices(sanitized).forEach(all::remove);
            out.put("unrecognized_by_device", all);
            int total = 0;
            for (List<String> l : all.values()) total += l.size();
            out.put("total_unrecognized", total);
        }
        // Also include device ingestion map + details for context
        out.put("device_ingestion", TrinetraSession.getAllDeviceIngestion(sanitized));
        out.put("device_vendors", TrinetraSession.getAllDeviceVendors(sanitized));
        out.put("device_details", TrinetraSession.getAllDeviceDetails(sanitized));
        System.out.println(TrinetraJson.prettyJson(out));
    }

    private static void handleDeviceAuditReport(String[] args) {
        if (args.length < 3) {
            System.err.println("Usage: TrinetraBridgeHelper device-audit-report <session> <device_id> [frameworks_csv]");
            System.exit(1);
        }
        String session = args[1];
        String deviceId = args[2];
        Set<String> filter = null;
        if (args.length >= 4 && args[3] != null && !args[3].isBlank() && !"_".equals(args[3])) {
            filter = new LinkedHashSet<>();
            for (String s : args[3].split(",")) {
                String t = s.trim();
                if (!t.isEmpty()) filter.add(t);
            }
        }
        Map<String, Object> res = TrinetraAuditReportBuilder.buildDeviceReport(session, deviceId, filter);
        if (res == null) {
            System.err.println("Device or session not found: " + session + "/" + deviceId);
            System.exit(2);
        }
        System.out.println(TrinetraJson.prettyJson(res));
    }

    private static void handleNlpSuggest(String[] args) {
        if (args.length < 2) {
            System.err.println("Usage: TrinetraBridgeHelper nlp-suggest <config_line> [vendor]");
            System.exit(1);
        }
        String line = args[1];
        String vendor = args.length >= 3 ? args[2] : "";
        NlpBridge.NlpPrediction p = NlpBridge.suggest(line, vendor);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("line", line);
        out.put("vendor_hint", vendor);
        if (p != null) {
            out.put("nlp", Map.of(
                "category", p.category,
                "control", p.control,
                "remediation", p.remediation,
                "confidence", p.confidence,
                "reasoning", p.reasoning,
                "source", "gemini_nlp"
            ));
        } else {
            out.put("nlp", null);
            out.put("note", "LLM unavailable or low confidence — use KNN advisory or manual mapping");
        }
        System.out.println(TrinetraJson.prettyJson(out));
    }

    // ── cmdc-04+23: file-relative remediation plan (no persistence, no chain write) ──
    private static void handleRemediationPlan(String[] args) {
        if (args.length < 4) {
            System.err.println("Usage: TrinetraBridgeHelper remediation-plan <vendor> <config_file> <vcodes_csv>");
            System.exit(1);
        }
        String vendor = args[1];
        String config = TrinetraCommon.readFileIfExists(Path.of(args[2]));
        if (config == null) { System.err.println("Config file not found"); System.exit(1); }
        List<String> vcodes = new ArrayList<>();
        for (String s : args[3].split(",")) { s = s.trim(); if (!s.isEmpty()) vcodes.add(s); }
        List<TrinetraRemediationPlanner.Plan> plans = TrinetraRemediationPlanner.plan(config, vendor, vcodes);
        List<Map<String, Object>> out = new ArrayList<>();
        for (TrinetraRemediationPlanner.Plan p : plans) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("vcode", p.vcode); m.put("vendor", p.vendor);
            m.put("patch_unified_diff", p.patchUnifiedDiff != null ? p.patchUnifiedDiff : "");
            m.put("target_lines", p.targetLines); m.put("rationale", p.rationale);
            m.put("guidance", p.guidance); m.put("skipped_idempotent", p.skippedIdempotent);
            out.add(m);
        }
        System.out.println(TrinetraJson.prettyJson(Map.of("plans", out, "validated_by", "java-only")));
    }

    // ── cmdc-25: in-memory preview (never writes chain) ──
    private static void handleRemediationPreview(String[] args) {
        if (args.length < 4) {
            System.err.println("Usage: TrinetraBridgeHelper remediation-preview <vendor> <orig_file> <patched_file> <vcodes_csv>");
            System.exit(1);
        }
        String vendor = args[1];
        String orig = TrinetraCommon.readFileIfExists(Path.of(args[2]));
        String patched = TrinetraCommon.readFileIfExists(Path.of(args[3]));
        if (orig == null || patched == null) { System.err.println("Config file not found"); System.exit(1); }
        List<String> vcodes = new ArrayList<>();
        for (String s : args[4].split(",")) { s = s.trim(); if (!s.isEmpty()) vcodes.add(s); }
        List<Map<String, Object>> validations = new ArrayList<>();
        boolean allPass = true;
        for (String vc : vcodes) {
            Map<String, Object> vr = TrinetraRemediationPlanner.validate(orig, patched, vendor, vc);
            validations.add(new LinkedHashMap<>(Map.of("vcode", vc.toUpperCase(java.util.Locale.ROOT), "validation", vr)));
            if (!Boolean.TRUE.equals(vr.get("pass"))) allPass = false;
        }
        // Parse baselines reflectively (vendor dispatch duplicated minimally: reuse planner parse via validate path)
        // For preview aggregation, re-evaluate via planner.preview using parsed baselines:
        java.util.Map<String, Object> preview = new LinkedHashMap<>();
        try {
            // Reconstruct baselines by calling adapter dispatch through validate internals:
            // simplest: parse via Cisco/Juniper/FortiOS dispatch copy
            SecurityBaseline before = parseVendorForPreview(orig, vendor);
            SecurityBaseline after = parseVendorForPreview(patched, vendor);
            preview = TrinetraRemediationPlanner.preview(vendor, before, after, vcodes, orig, patched);
        } catch (Exception e) {
            preview.put("error", e.getMessage());
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("validations", validations);
        out.put("all_pass", allPass);
        out.put("preview", preview);
        out.put("validated_by", "java-only");
        System.out.println(TrinetraJson.prettyJson(out));
    }

    private static void handleRemediationApply(String[] args) {
        if (args.length < 4) { System.err.println("Usage: TrinetraBridgeHelper remediation-apply <vendor> <config_file> <vcodes_csv>"); System.exit(1); }
        String vendor = args[1];
        String config = TrinetraCommon.readFileIfExists(Path.of(args[2]));
        if (config == null) { System.err.println("Config file not found"); System.exit(1); }
        java.util.List<String> vcodes = new java.util.ArrayList<>();
        for (String s : args[3].split(",")) { s = s.trim(); if (!s.isEmpty()) vcodes.add(s); }
        String patched = TrinetraRemediationPlanner.buildPatched(config, vendor, vcodes);
        java.util.Map<String, Object> out = new java.util.LinkedHashMap<>();
        out.put("patched_config", patched);
        System.out.println(TrinetraJson.prettyJson(out));
    }

    private static String loadStoredConfig(String session, String deviceId) {
        String san = TrinetraCommon.sanitizeName(session);
        String safe = TrinetraCommon.sanitizeName(deviceId);
        java.nio.file.Path art = TrinetraCommon.sessionArtifactsDir(san);
        for (String cand : new String[]{safe + "_uploaded_config.txt", safe + "_config.txt"}) {
            String c = TrinetraCommon.readFileIfExists(art.resolve(cand));
            if (c != null && !c.isBlank()) return c;
        }
        try (java.util.stream.Stream<java.nio.file.Path> s = java.nio.file.Files.list(art)) {
            java.util.List<java.nio.file.Path> all = s.toList();
            all.sort((a, b2) -> Long.compare(b2.toFile().lastModified(), a.toFile().lastModified()));
            for (java.nio.file.Path f : all) {
                if (f.getFileName().toString().startsWith(safe)) {
                    String c = TrinetraCommon.readFileIfExists(f);
                    if (c != null && !c.isBlank() && c.length() <= 1024 * 1024) return c;
                }
            }
        } catch (Exception ignored) {}
        return null;
    }

    private static void handleRemediationPlanStored(String[] args) {
        if (args.length < 4) { System.err.println("Usage: TrinetraBridgeHelper remediation-plan-stored <session> <device> <vcodes_csv> [vendor]"); System.exit(1); }
        String session = args[1]; String device = args[2]; String vcodes = args[3];
        String vendor = args.length >= 5 ? args[4] : "";
        String config = loadStoredConfig(session, device);
        if (config == null) { System.err.println("No stored config for device: " + device); System.exit(2); }
        if (vendor == null || vendor.isBlank() || vendor.equalsIgnoreCase("auto")) {
            Map<String, String> vm = TrinetraSession.getAllDeviceVendors(TrinetraCommon.sanitizeName(session));
            vendor = vm.getOrDefault(device, "cisco");
        }
        List<String> vcs = new java.util.ArrayList<>();
        for (String s : vcodes.split(",")) { s = s.trim(); if (!s.isEmpty()) vcs.add(s); }
        List<TrinetraRemediationPlanner.Plan> plans = TrinetraRemediationPlanner.plan(config, vendor, vcs);
        java.util.List<Map<String, Object>> out = new java.util.ArrayList<>();
        for (TrinetraRemediationPlanner.Plan pl : plans) {
            Map<String, Object> m = new java.util.LinkedHashMap<>();
            m.put("vcode", pl.vcode); m.put("vendor", pl.vendor);
            m.put("patch_unified_diff", pl.patchUnifiedDiff != null ? pl.patchUnifiedDiff : "");
            m.put("target_lines", pl.targetLines); m.put("rationale", pl.rationale);
            m.put("guidance", pl.guidance); m.put("skipped_idempotent", pl.skippedIdempotent);
            out.add(m);
        }
        System.out.println(TrinetraJson.prettyJson(Map.of("plans", out, "validated_by", "java-only", "source", "stored-artifact")));
    }

    private static SecurityBaseline parseVendorForPreview(String config, String vendor) {        String v = vendor == null ? "" : vendor.toLowerCase(java.util.Locale.ROOT);
        if (v.contains("cisco")) return CiscoBaselineAdapter.parse(config, vendor);
        if (v.contains("juniper") || v.contains("junos")) return JuniperBaselineAdapter.parse(config, vendor);
        if (v.contains("forti")) return FortiGateBaselineAdapter.parse(config, vendor);
        if (v.contains("palo") || v.contains("pan-os")) return PaloAltoBaselineAdapter.parse(config, vendor);
        if (v.contains("sonic")) return SonicBaselineAdapter.parse(config, vendor);
        if (v.contains("aws")) return AwsBaselineAdapter.parse(config, vendor);
        return CiscoBaselineAdapter.parse(config, vendor);
    }

    private static void handleTopology(String[] args) {
        if (args.length < 2) { System.err.println("Usage: TrinetraBridgeHelper topology <session>"); System.exit(1); }
        String session = args[1];
        Map<String, Object> topo = TrinetraTopologyBuilder.build(TrinetraCommon.sanitizeName(session));
        Map<String, SecurityBaseline> bases = TrinetraSession.getAllDeviceBaselines(TrinetraCommon.sanitizeName(session));
        Map<String, Object> blast = new LinkedHashMap<>();
        Map<String, Object> blastPaths = new LinkedHashMap<>();
        for (Map.Entry<String, SecurityBaseline> e : bases.entrySet()) {
            Map<String, Object> per = new LinkedHashMap<>();
            per.put("V-003", TrinetraTopologyBuilder.exposedInterfaces(e.getValue(), "V-003"));
            per.put("V-071", TrinetraTopologyBuilder.exposedInterfaces(e.getValue(), "V-071"));
            blast.put(e.getKey(), per);
            Map<String, Object> full = new LinkedHashMap<>();
            for (String vc : new String[]{"V-003", "V-006", "V-013", "V-057", "V-071", "V-108"}) {
                full.put(vc, TrinetraTopologyBuilder.blastPaths(e.getValue(), vc));
            }
            blastPaths.put(e.getKey(), full);
        }
        Map<String, Object> out = new LinkedHashMap<>(topo);
        out.put("blast_lite", blast);
        out.put("blast_paths", blastPaths);
        out.put("session", TrinetraCommon.sanitizeName(session));
        System.out.println(TrinetraJson.prettyJson(out));
    }

    // ── Content sanity (mirrors bridge/config_validation.py) ──
    private static boolean looksLikeHtml(String content) {
        if (content == null || content.isBlank()) return false;
        String head = content.length() > 65536 ? content.substring(0, 65536) : content;
        String lower = head.toLowerCase();
        if (lower.contains("<!doctype html") || lower.contains("<html") || lower.contains("<head") || lower.contains("<body") || lower.contains("<script")) return true;
        if (lower.contains("window.ytcfg") || lower.contains("emergency_base_url") || lower.contains("ytinitialdata")) return true;
        String stripped = head.strip();
        if (stripped.startsWith("{") && stripped.toLowerCase().contains("\"error\"")) {
            // JSON error response
            if (stripped.contains("{") && stripped.contains("}") && stripped.length() < 5000) return true;
        }
        return false;
    }

    private static boolean isPlausibleConfig(String content) {
        if (content == null || content.isBlank()) return false;
        if (content.contains("\u0000")) return false;
        if (looksLikeHtml(content)) return false;
        String trimmed = content.trim();
        // Allow JSON for cloud/SONiC (AWS Security Groups, SONiC config_db.json)
        if (trimmed.startsWith("{") && (trimmed.contains("\"SecurityGroups\"") || trimmed.contains("\"DEVICE_METADATA\"") || trimmed.contains("\"ACL_TABLE\"") || trimmed.contains("\"NetworkAcls\"") || trimmed.contains("\"GroupId\""))) {
            return true;
        }
        String lowerHead = content.length() > 4096 ? content.substring(0, 4096).toLowerCase() : content.toLowerCase();
        if ((lowerHead.contains("404 not found") || lowerHead.contains("500 internal server error") || lowerHead.contains("error_204")) && configLikenessRatio(content) < 0.30) {
            return false;
        }
        String[] lines = content.split("\\r?\\n");
        int nonEmpty = 0;
        for (String l : lines) if (!l.trim().isEmpty()) nonEmpty++;
        if (nonEmpty >= 5) {
            double ratio = configLikenessRatio(content);
            if (ratio < 0.30) return false;
        }
        return true;
    }

    private static double configLikenessRatio(String content) {
        if (content == null || content.isBlank()) return 0.0;
        if (content.contains("\u0000")) return 0.0;
        String[] rawLines = content.split("\\r?\\n");
        List<String> lines = new ArrayList<>();
        for (String l : rawLines) if (!l.trim().isEmpty()) lines.add(l);
        if (lines.isEmpty()) return 0.0;
        int configLike = 0;
        for (String line : lines) {
            String stripped = line.trim();
            if (stripped.contains("<") && stripped.contains(">")) continue;
            if (stripped.length() > 500) continue;
            // Config line shape: starts with alphanum/!/# and contains typical CLI tokens
            if (line.matches("(?i)^\\s*(?:[!#].*|[A-Za-z0-9][\\w\\-\\./:]*(\\s+[\\w\\-\\./:,\\[\\]{};='\"\\(\\)]+)*)\\s*$")) {
                configLike++;
            }
        }
        return (double) configLike / lines.size();
    }
}

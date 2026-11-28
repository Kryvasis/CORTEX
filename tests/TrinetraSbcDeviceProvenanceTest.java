import java.nio.file.*;
import java.util.*;

/**
 * Phase 1 regression for SBC device provenance.
 *
 * Verifies that a SBC-supplied bundle is recorded as `sbc_device` across the
 * device registry, normalized findings, and the assessment snapshot while the
 * legacy upload/live_fetch tags remain constrained to their prior meanings.
 *
 * Run via `make test-java` (temp trinetra.root).
 */
public class TrinetraSbcDeviceProvenanceTest {
    private static int failures = 0;

    private static void expect(boolean condition, String message) {
        if (condition) {
            System.out.println("  [ok] " + message);
        } else {
            failures++;
            System.err.println("  [FAIL] " + message);
        }
    }

    private static String fixture() throws Exception {
        return Files.readString(Path.of("demo", "security-test-pack", "cisco-insecure.txt"));
    }

    private static TrinetraConfigIngestor.IngestResult ingest(String session, String method) throws Exception {
        expect(TrinetraSession.createSession(session, "sbc-provenance") != null,
            "created isolated session " + session);
        return TrinetraConfigIngestor.ingest(session, "sbc-router-01", "Cisco", fixture(),
            "sbc-router-01.cfg", "SBC-SERIAL-01", "SBC-MODEL-01", "IOS-XE", method);
    }

    private static void expectOnlyIngestionTag(String session, String expected) {
        Map<String, Map<String, Object>> ingestion = TrinetraSession.getAllDeviceIngestion(session);
        Map<String, Object> entry = ingestion.get("sbc-router-01");
        expect(entry != null && expected.equals(entry.get("method")),
            "device registry reports ingestion_method=" + expected + " for " + session);

        List<Map<String, Object>> results = TrinetraSession.getNormalizedResults(session);
        expect(!results.isEmpty(), "normalized results written for " + session);
        boolean allTagged = true;
        for (Map<String, Object> row : results) {
            if (!expected.equals(row.get("ingestion_method"))) allTagged = false;
        }
        expect(allTagged, "all normalized results report ingestion_method=" + expected + " for " + session);

        boolean findingsTagged = true;
        for (Map<String, Object> finding : TrinetraSession.getFindings(session)) {
            if (finding.containsKey("ingestion_method") && !expected.equals(finding.get("ingestion_method"))) {
                findingsTagged = false;
            }
        }
        expect(findingsTagged, "config findings do not contradict ingestion_method=" + expected + " for " + session);
    }

    private static void expectSnapshotTag(String session, String assessmentId, String expected) throws Exception {
        Path snapshot = TrinetraCommon.sessionArtifactsDir(session)
            .resolve("assessments")
            .resolve(assessmentId + ".json");
        expect(Files.exists(snapshot), "assessment snapshot exists for " + session);
        Map<String, Object> json = TrinetraCommon.readJsonFile(snapshot);
        expect(expected.equals(json.get("ingestion_method")),
            "assessment snapshot records ingestion_method=" + expected + " for " + session);
    }

    private static void setupSyntheticEnv(Path root) throws Exception {
        List<String> codes = List.of("V-003", "V-006", "V-007", "V-013", "V-057", "V-058", "V-071");
        StringBuilder map = new StringBuilder("{\n");
        for (int i = 0; i < codes.size(); i++) {
            String code = codes.get(i);
            map.append("  \"").append(code).append("\": {\n")
               .append("    \"name\": \"Synthetic config check ").append(code).append("\",\n")
               .append("    \"category\": \"synthetic\",\n")
               .append("    \"tool\": \"builtin\",\n")
               .append("    \"script\": \"").append(code).append(".sh\",\n")
               .append("    \"decision_rule\": {\n")
               .append("      \"method\": \"manual_review_required\",\n")
               .append("      \"pass_criteria\": \"\",\n")
               .append("      \"fail_criteria\": \"\"\n")
               .append("    },\n")
               .append("    \"default_severity\": \"Low\"\n")
               .append("  }").append(i + 1 < codes.size() ? "," : "").append("\n");
        }
        map.append("}\n");
        Files.writeString(root.resolve("2_static_map.json"), map.toString());
        Files.writeString(root.resolve("3_decision_engine.csv"),
            "code,test_name,category,tool,script,eval_method,pass_criteria,"
            + "fail_criteria,default_severity,fallback_method,requires_external_tool\n");

        Path configDir = root.resolve("config");
        Files.createDirectories(configDir);
        Files.copy(Path.of("config", "compliance_manifest.json"),
            configDir.resolve("compliance_manifest.json"), StandardCopyOption.REPLACE_EXISTING);
    }

    public static void main(String[] args) throws Exception {
        System.out.println("=== TrinetraSbcDeviceProvenanceTest (sbc_device provenance) ===");
        setupSyntheticEnv(Path.of(System.getProperty("trinetra.root")));

        TrinetraConfigIngestor.IngestResult sbc = ingest("sbc-device-provenance", "sbc_device");
        expect("sbc_device".equals(sbc.ingestionMethod), "ingest result reports sbc_device");
        expectOnlyIngestionTag("sbc-device-provenance", "sbc_device");
        expectSnapshotTag("sbc-device-provenance", sbc.assessmentId, "sbc_device");

        TrinetraConfigIngestor.IngestResult live = ingest("sbc-device-live-control", "live_fetch");
        expect("live_fetch".equals(live.ingestionMethod), "live_fetch provenance remains unchanged");
        expectOnlyIngestionTag("sbc-device-live-control", "live_fetch");
        expectSnapshotTag("sbc-device-live-control", live.assessmentId, "live_fetch");

        TrinetraConfigIngestor.IngestResult unknown = ingest("sbc-device-unknown-control", "untrusted_method");
        expect("config_upload".equals(unknown.ingestionMethod), "unknown provenance is constrained to config_upload");
        expectOnlyIngestionTag("sbc-device-unknown-control", "config_upload");
        expectSnapshotTag("sbc-device-unknown-control", unknown.assessmentId, "config_upload");

        if (failures > 0) throw new AssertionError(failures + " SBC provenance assertion(s) failed");
        System.out.println("TrinetraSbcDeviceProvenanceTest passed (sbc_device provenance regression)");
    }
}

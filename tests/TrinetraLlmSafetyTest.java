import java.nio.file.*;
import java.util.*;

/** Redaction before LLM use, and detailed-report handling of untrusted LLM text. */
public class TrinetraLlmSafetyTest {
    private static int failures = 0;

    private static void check(String name, boolean ok) {
        System.out.println((ok ? "  [ok] " : "  [FAIL] ") + name);
        if (!ok) failures++;
    }

    /** The suite runs in an empty root, so bring in the control definitions. */
    private static void installDefinitions() throws Exception {
        Path root = Path.of(System.getProperty("trinetra.root"));
        Files.createDirectories(root.resolve("config"));
        for (String file : List.of("config/compliance_manifest.json", "2_static_map.json", "3_decision_engine.csv"))
            Files.copy(Path.of(System.getProperty("user.dir"), file), root.resolve(file),
                StandardCopyOption.REPLACE_EXISTING);
    }

    public static void main(String[] args) throws Exception {
        installDefinitions();
        for (String[] c : new String[][] {
                {"enable password hunter2", "hunter2"},
                {"username a privilege 15 secret 9 $9$abcDEF", "abcDEF"},
                {"snmp-server community s3cret RO", "s3cret"},
                {"set psksecret vpnpass", "vpnpass"},
                {"copy ftp://admin:pw123@10.0.0.1/x", "pw123"},
                {"config system snmp community\n set name corp-ro\nend", "corp-ro"}}) {
            check("redacts " + c[1], !TrinetraRedactor.config(c[0]).contains(c[1]));
        }
        check("keeps ordinary directive",
            TrinetraRedactor.config("service password-encryption").equals("service password-encryption"));
        Object safe = TrinetraBrain.forPrompt(Map.of("raw_output", "enable password hunter2",
            "notes", List.of("enable password hunter2")));
        check("session state drops raw output and redacts", !String.valueOf(safe).contains("hunter2"));

        String session = "llm_safety";
        TrinetraSession.createSession(session, "t");
        TrinetraConfigIngestor.ingest(session, "edge1", "Cisco",
            "hostname edge1\nip ssh version 1\nenable password hunter2\n", "edge1.txt");

        List<String> prompts = new ArrayList<>();
        TrinetraNarrativeGenerator.setLlmCall(p -> {
            prompts.add(p);
            return "{\"executive_summary\":\"Weak management access.\",\"findings\":["
                + "{\"ref\":\"F1\",\"explanation\":\"Legacy protocol.\\n| a | b |\",\"impact\":\"Interception <!-- x -->\","
                + "\"remediation\":[\"1. ip ssh version 2\",\"write memory\"],\"verification\":\"show ip ssh\"},"
                + "{\"ref\":\"F999\",\"explanation\":\"INVENTED FINDING\"},"
                + "{\"ref\":\"F2\",\"explanation\":\"Score is 99% compliant\"}]}";
        });
        String report = TrinetraDetailedReport.render(session, null, null);
        check("findings reach the prompt", String.join("", prompts).contains("\"F2\""));
        check("prompt carries no secret", !String.join("", prompts).contains("hunter2"));
        check("prompt omits device id", !String.join("", prompts).contains("edge1"));
        check("report carries no secret", !report.contains("hunter2"));
        check("AI steps are labelled and renumbered",
            report.contains("AI-written, review before use") && report.contains("- Step 1: ip ssh version 2"));
        check("invented finding ignored", !report.contains("INVENTED"));
        check("percentage claim rejected", !report.contains("99%"));
        check("table and comment markup stripped", !report.contains("|") && !report.contains("<!-- x"));
        check("unresolved section present", report.contains("### Unresolved checks"));

        TrinetraNarrativeGenerator.setLlmCall(p -> null);
        String offline = TrinetraDetailedReport.render(session, null, null);
        check("offline report uses built-in guidance",
            offline.contains("built-in, review before use") && !offline.contains("(AI-written"));
        TrinetraNarrativeGenerator.resetLlmCall();

        if (failures > 0) System.exit(1);
        System.out.println("TrinetraLlmSafetyTest passed");
    }
}

import java.nio.file.*;
import java.util.*;

/** Regression tests for bounded, informational multi-vendor text observations. */
public class ConfigObservationsVendorTest {
    private static int failures = 0;

    @SuppressWarnings("unchecked")
    private static Map<String, Map<String, Object>> observations(String fixture, String vendor) throws Exception {
        String raw = Files.readString(Path.of("demo", "security-test-pack", fixture));
        Map<String, Object> review = TrinetraConfigObservations.review(vendor, raw);
        Map<String, Map<String, Object>> byId = new LinkedHashMap<>();
        for (Object item : (List<Object>) review.get("observations")) {
            Map<String, Object> row = (Map<String, Object>) item;
            byId.put(String.valueOf(row.get("id")), row);
        }
        return byId;
    }

    private static void expectParser(String fixture, String vendor, String expected) throws Exception {
        String raw = Files.readString(Path.of("demo", "security-test-pack", fixture));
        String actual = String.valueOf(TrinetraConfigObservations.review(vendor, raw).get("parser"));
        if (!expected.equals(actual)) {
            failures++;
            System.err.println("FAIL parser " + fixture + ": expected " + expected + ", got " + actual);
        }
    }

    @SuppressWarnings("unchecked")
    private static void expectLines(Map<String, Map<String, Object>> rows, String id, int... expected) {
        List<Integer> actual = (List<Integer>) rows.get(id).get("line_numbers");
        List<Integer> wanted = new ArrayList<>();
        for (int value : expected) wanted.add(value);
        if (!wanted.equals(actual)) {
            failures++;
            System.err.println("FAIL " + id + ": expected " + wanted + ", got " + actual);
        }
        String status = String.valueOf(rows.get(id).get("status"));
        String expectedStatus = expected.length == 0 ? "not_observed" : "observed_risk";
        if (!expectedStatus.equals(status)) {
            failures++;
            System.err.println("FAIL status " + id + ": expected " + expectedStatus + ", got " + status);
        }
    }

    public static void main(String[] args) throws Exception {
        expectParser("cisco-insecure.txt", "Cisco", "ios-text-observations-v1");
        expectParser("juniper-insecure.txt", "Juniper", "junos-text-observations-v1");
        expectParser("fortios-insecure.txt", "FortiOS", "fortios-text-observations-v1");
        expectParser("juniper-incomplete.txt", "PAN-OS", "unsupported");

        Map<String, Map<String, Object>> cisco = observations("cisco-insecure.txt", "Cisco");
        expectLines(cisco, "CFG-SSH1", 6);
        expectLines(cisco, "CFG-HTTP", 7);
        expectLines(cisco, "CFG-TELNET", 11);
        expectLines(cisco, "CFG-SNMP", 8, 9);

        Map<String, Map<String, Object>> juniperInsecure = observations("juniper-insecure.txt", "Juniper");
        expectLines(juniperInsecure, "CFG-JUNI-SSH1", 4);
        expectLines(juniperInsecure, "CFG-JUNI-TELNET", 5);
        expectLines(juniperInsecure, "CFG-JUNI-HTTP");
        expectLines(juniperInsecure, "CFG-JUNI-SNMP", 7, 8);
        expectLines(juniperInsecure, "CFG-JUNI-PASSWD");

        Map<String, Map<String, Object>> juniperHardened = observations("juniper-hardened-excerpt.txt", "Juniper");
        expectLines(juniperHardened, "CFG-JUNI-SSH1");
        expectLines(juniperHardened, "CFG-JUNI-TELNET");
        expectLines(juniperHardened, "CFG-JUNI-HTTP");
        expectLines(juniperHardened, "CFG-JUNI-SNMP");
        expectLines(juniperHardened, "CFG-JUNI-PASSWD");

        Map<String, Map<String, Object>> juniperLastWins = observations("juniper-ambiguous-last-wins.txt", "Juniper");
        expectLines(juniperLastWins, "CFG-JUNI-SSH1");
        expectLines(juniperLastWins, "CFG-JUNI-TELNET");
        expectLines(juniperLastWins, "CFG-JUNI-HTTP");

        Map<String, Map<String, Object>> fortiosInsecure = observations("fortios-insecure.txt", "FortiOS");
        expectLines(fortiosInsecure, "CFG-FGT-SSH1");
        expectLines(fortiosInsecure, "CFG-FGT-HTTP", 5);
        expectLines(fortiosInsecure, "CFG-FGT-TELNET", 5);
        expectLines(fortiosInsecure, "CFG-FGT-SNMP", 18);
        expectLines(fortiosInsecure, "CFG-FGT-PASSWD", 13);

        Map<String, Map<String, Object>> fortiosHardened = observations("fortios-hardened-excerpt.txt", "FortiOS");
        expectLines(fortiosHardened, "CFG-FGT-SSH1");
        expectLines(fortiosHardened, "CFG-FGT-HTTP");
        expectLines(fortiosHardened, "CFG-FGT-TELNET");
        expectLines(fortiosHardened, "CFG-FGT-SNMP");
        expectLines(fortiosHardened, "CFG-FGT-PASSWD");

        Map<String, Map<String, Object>> fortiosLastWins = observations("fortios-ambiguous-last-wins.txt", "FortiOS");
        expectLines(fortiosLastWins, "CFG-FGT-HTTP");
        expectLines(fortiosLastWins, "CFG-FGT-TELNET");

        String negative = "# set system services telnet\n! set allowaccess ping http\nbanner motd ^X\nset snmp community public\n^X\n";
        Map<String, Object> negativeReview = TrinetraConfigObservations.review("Juniper", negative);
        for (Object item : (List<Object>) negativeReview.get("observations")) {
            Map<String, Object> row = (Map<String, Object>) item;
            if (!"not_observed".equals(row.get("status"))) {
                failures++;
                System.err.println("FAIL ignored comment/banner line produced an observation: " + row.get("id"));
            }
        }

        if (failures > 0) throw new AssertionError(failures + " observation assertion(s) failed");
        System.out.println("ConfigObservationsVendorTest passed (multi-vendor observation regression)");
    }
}

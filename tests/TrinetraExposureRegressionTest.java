/** Regressions: JunOS SSHv1 false pass, and port 123 reported as Telnet. */
public class TrinetraExposureRegressionTest {
    private static int failures = 0;

    private static void check(String name, boolean ok) {
        System.out.println((ok ? "  [ok] " : "  [FAIL] ") + name);
        if (!ok) failures++;
    }

    private static String sshVerdict(String config) {
        SecurityBaseline b = JuniperBaselineAdapter.parse(config, "Juniper");
        return SemanticControlEvaluator.evaluate("V-006", b, config).verdict.name();
    }

    private static int telnetPaths(String port) {
        String config = "access-list 101 permit tcp any host 10.0.0.1 " + port
            + "\ninterface Gi0/0\n ip access-group 101 in\n";
        return TrinetraTopologyBuilder.blastPaths(CiscoBaselineAdapter.parse(config, "Cisco"), "V-071").size();
    }

    public static void main(String[] args) {
        String v1 = "set system services ssh protocol-version v1\n";
        check("v1 alone fails", "FAIL".equals(sshVerdict(v1)));
        check("v1 survives a later sibling statement",
            "FAIL".equals(sshVerdict(v1 + "set system services ssh root-login deny\n")));
        check("v1 after a sibling statement fails",
            "FAIL".equals(sshVerdict("set system services ssh root-login deny\n" + v1)));
        check("later v2 supersedes v1",
            "PASS".equals(sshVerdict(v1 + "set system services ssh protocol-version v2\n")));
        check("bare ssh service keeps the v2 default",
            "PASS".equals(sshVerdict("set system services ssh\n")));
        check("eq 123 is not telnet", telnetPaths("eq 123") == 0);
        check("eq 2323 is not telnet", telnetPaths("eq 2323") == 0);
        check("eq 23 is telnet", telnetPaths("eq 23") == 1);
        check("eq telnet is telnet", telnetPaths("eq telnet") == 1);
        check("range 20 25 covers telnet", telnetPaths("range 20 25") == 1);
        if (failures > 0) System.exit(1);
        System.out.println("TrinetraExposureRegressionTest passed");
    }
}

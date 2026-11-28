import java.util.*;
import java.util.regex.*;

/**
 * Bounded vendor text observations, NOT runtime tests or benchmark verdicts.
 * Observations disclose risky directives visible in supplied text. Absence is
 * never a pass, and new vendor rules are informational until separately wired
 * into a semantic verdict.
 */
public final class TrinetraConfigObservations {
    private static final String IOS = "ios-text-observations-v1";
    private static final String JUNOS = "junos-text-observations-v1";
    private static final String FORTIOS = "fortios-text-observations-v1";

    public static Map<String, Object> review(String vendor, String content) {
        Map<String, Object> review = new LinkedHashMap<>();
        String canonicalVendor = canonicalVendor(vendor);
        String parser = parserFor(canonicalVendor, content);
        review.put("parser", parser);
        review.put("scope", "Explicit directives in supplied text only. Absence is not a pass; comments and banners are excluded. "
                + "Juniper and FortiOS rules honour later superseding directives and block scope. "
                + "Does not establish effective configuration, reachability, authentication, or compliance.");
        List<Map<String, Object>> observations = new ArrayList<>();
        review.put("observations", observations);
        if (parser.equals("unsupported")) return review;

        String[][] rules = parser.equals(IOS) ? iosRules() : parser.equals(JUNOS) ? junosRules() : fortiosRules();
        List<String> lines = Arrays.asList(content.split("\\r?\\n", -1));
        Set<Integer> ignored = ignoredLines(lines);
        List<String> blockPaths = fortiosBlockPaths(lines);
        Map<String, List<Integer>> evidence = evidenceByRule(parser, lines, ignored, blockPaths, rules);

        for (String[] rule : rules) {
            List<Integer> evidenceLines = evidence.getOrDefault(rule[0], new ArrayList<Integer>());
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", rule[0]); row.put("title", rule[1]);
            row.put("status", evidenceLines.isEmpty() ? "not_observed" : "observed_risk");
            // Store locations, never repeat passwords or community strings in summaries.
            row.put("line_numbers", evidenceLines); row.put("next_step", rule[3]);
            observations.add(row);
        }
        return review;
    }

    private static String canonicalVendor(String vendor) {
        String value = String.valueOf(vendor == null ? "" : vendor).toLowerCase(Locale.ROOT);
        if (value.contains("juniper") || value.contains("junos")) return "Juniper";
        if (value.contains("fortios") || value.contains("fortigate") || value.contains("fortinet")) return "FortiOS";
        if (value.contains("cisco")) return "Cisco";
        return String.valueOf(vendor == null ? "" : vendor);
    }

    private static String parserFor(String vendor, String content) {
        if ("Cisco".equals(vendor) && !content.toLowerCase(Locale.ROOT).contains("nx-os")) return IOS;
        if ("Juniper".equals(vendor)) return JUNOS;
        if ("FortiOS".equals(vendor)) return FORTIOS;
        return "unsupported";
    }

    private static String[][] iosRules() {
        return new String[][] {
            {"CFG-SSH1", "SSH version 1 directive", "ip\\s+ssh\\s+version\\s+1", "Verify supported SSHv2 configuration and effective service state for this OS version."},
            {"CFG-HTTP", "Unencrypted HTTP server directive", "ip\\s+http\\s+server", "Review whether HTTP management is needed and verify encrypted management and access restrictions."},
            {"CFG-TELNET", "Telnet-capable inbound transport directive", "transport\\s+input\\s+(?:.*\\btelnet\\b.*|all)", "Review the enclosing line context and migrate management access to an approved encrypted protocol."},
            {"CFG-SNMP", "Default SNMP community directive", "snmp-server\\s+community\\s+(?:public|private)(?:\\s+.*)?", "Review SNMP necessity, community exposure and supported authenticated/encrypted alternatives."},
            {"CFG-PASSWORD", "Type 0 or type 7 password directive", "(?:username\\s+\\S+\\s+(?:privilege\\s+\\d+\\s+)?password|enable\\s+password|password)\\s+[07]\\s+.+", "Review supported secret storage for this platform; rotate exposed credentials using a reviewed change plan."}
        };
    }

    private static String[][] junosRules() {
        return new String[][] {
            {"CFG-JUNI-SSH1", "SSH protocol version 1 directive", "set\\s+system\\s+services\\s+ssh\\s+protocol-version\\s+v1\\b.*", "Verify the effective SSH protocol version and supported SSHv2 configuration."},
            {"CFG-JUNI-TELNET", "Telnet service directive", "set\\s+system\\s+services\\s+telnet\\b(?:\\s+.*)?", "Review the effective service state and migrate management access to an approved encrypted protocol."},
            {"CFG-JUNI-HTTP", "Unencrypted web-management directive", "set\\s+system\\s+services\\s+web-management\\s+http\\b(?:\\s+.*)?", "Review whether HTTP management is needed and verify encrypted management and access restrictions."},
            {"CFG-JUNI-SNMP", "Default SNMP community directive", "set\\s+snmp\\s+community\\s+(?:public|private)\\b(?:\\s+.*)?", "Review SNMP necessity, community exposure and supported authenticated/encrypted alternatives."},
            {"CFG-JUNI-PASSWD", "Plain-text authentication directive", "set\\s+system\\s+(?:login\\s+user\\s+\\S+\\s+authentication\\s+|root-authentication\\s+)plain-text-password\\b.*", "Review supported secret storage for this platform; rotate exposed credentials using a reviewed change plan."}
        };
    }

    private static String[][] fortiosRules() {
        return new String[][] {
            {"CFG-FGT-SSH1", "SSH version 1 directive", "set\\s+admin-ssh\\s+v1\\b.*", "Verify the effective SSH protocol version for this FortiOS release."},
            {"CFG-FGT-HTTP", "HTTP management in interface access", "set\\s+allowaccess\\s+.*", "Review the effective allowaccess list and migrate management access to an approved encrypted protocol."},
            {"CFG-FGT-TELNET", "Telnet management in interface access", "set\\s+allowaccess\\s+.*", "Review the effective allowaccess list and migrate management access to an approved encrypted protocol."},
            {"CFG-FGT-SNMP", "Default SNMP community directive", "set\\s+name\\s+\"?(?:public|private)\"?\\s*$", "Review SNMP necessity, community exposure and supported authenticated/encrypted alternatives."},
            {"CFG-FGT-PASSWD", "Plaintext-looking admin password directive", "set\\s+password\\s+\\S+", "Review supported secret storage for this platform; rotate exposed credentials using a reviewed change plan."}
        };
    }

    private static Set<Integer> ignoredLines(List<String> lines) {
        Set<Integer> ignored = new HashSet<>();
        String delimiter = null;
        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i).trim();
            if (delimiter != null) {
                ignored.add(i);
                if (line.contains(delimiter)) delimiter = null;
                continue;
            }
            if (line.startsWith("!") || line.startsWith("#")) ignored.add(i);
            Matcher banner = Pattern.compile("(?i)^banner\\s+\\S+\\s+(.+)$").matcher(line);
            if (banner.find()) {
                ignored.add(i);
                String text = banner.group(1);
                String token = text.startsWith("^") && text.length() > 1 ? text.substring(0, 2) : text.substring(0, 1);
                if (!text.substring(token.length()).contains(token)) delimiter = token;
            }
        }
        return ignored;
    }

    private static List<String> fortiosBlockPaths(List<String> lines) {
        List<String> paths = new ArrayList<>();
        List<String> stack = new ArrayList<>();
        for (String raw : lines) {
            String line = raw.trim();
            if (line.matches("(?i)^config\\s+.+$")) {
                stack.clear();
                stack.add(line.toLowerCase(Locale.ROOT));
            } else if (line.matches("(?i)^edit\\s+.+$")) {
                if (stack.size() > 1) stack.remove(stack.size() - 1);
                stack.add(line.toLowerCase(Locale.ROOT));
            } else if (line.matches("(?i)^next\\b")) {
                if (stack.size() > 1) stack.remove(stack.size() - 1);
            } else if (line.matches("(?i)^end\\b")) {
                stack.clear();
            }
            paths.add(String.join(" > ", stack));
        }
        return paths;
    }

    private static Map<String, List<Integer>> evidenceByRule(String parser, List<String> lines,
            Set<Integer> ignored, List<String> blockPaths, String[][] rules) {
        Map<String, List<Integer>> evidence = new HashMap<>();
        for (String[] rule : rules) {
            Pattern pattern = Pattern.compile("^(?:" + rule[2] + ")$", Pattern.CASE_INSENSITIVE);
            evidence.put(rule[0], regexEvidenceLines(lines, ignored, pattern));
        }
        if (parser.equals(JUNOS)) {
            evidence.put("CFG-JUNI-SSH1", junosEffectiveStateLines(lines, ignored,
                    "set\\s+system\\s+services\\s+ssh\\s+protocol-version\\s+v1\\b.*",
                    "(?:delete|unset|deactivate)\\s+system\\s+services\\s+ssh\\s+protocol-version\\s+v1\\b.*|set\\s+system\\s+services\\s+ssh\\s+protocol-version\\s+v2\\b.*"));
            evidence.put("CFG-JUNI-TELNET", junosEffectiveStateLines(lines, ignored,
                    "set\\s+system\\s+services\\s+telnet\\b(?:\\s+.*)?",
                    "(?:delete|unset|deactivate)\\s+system\\s+services\\s+telnet\\b(?:\\s+.*)?"));
            evidence.put("CFG-JUNI-HTTP", junosEffectiveStateLines(lines, ignored,
                    "set\\s+system\\s+services\\s+web-management\\s+http\\b(?:\\s+.*)?",
                    "(?:delete|unset|deactivate)\\s+system\\s+services\\s+web-management\\s+http\\b(?:\\s+.*)?"));
        }
        if (parser.equals(FORTIOS)) {
            evidence.put("CFG-FGT-SSH1", scopedEvidenceLines(lines, ignored, blockPaths,
                    "config system global", "set\\s+admin-ssh\\s+v1\\b.*"));
            evidence.put("CFG-FGT-HTTP", fortiosAllowaccessLines(lines, ignored, blockPaths, "http"));
            evidence.put("CFG-FGT-TELNET", fortiosAllowaccessLines(lines, ignored, blockPaths, "telnet"));
            evidence.put("CFG-FGT-SNMP", scopedEvidenceLines(lines, ignored, blockPaths,
                    "config system snmp community", "set\\s+name\\s+\"?(?:public|private)\"?\\s*$"));
            evidence.put("CFG-FGT-PASSWD", fortiosPlaintextPasswordLines(lines, ignored, blockPaths));
        }
        return evidence;
    }

    private static List<Integer> regexEvidenceLines(List<String> lines, Set<Integer> ignored, Pattern pattern) {
        List<Integer> found = new ArrayList<>();
        for (int i = 0; i < lines.size(); i++) {
            if (!ignored.contains(i) && pattern.matcher(lines.get(i).trim()).matches()) found.add(i + 1);
        }
        return found;
    }

    /** Keep only the last risk directive unless a later clear directive supersedes it. */
    private static List<Integer> junosEffectiveStateLines(List<String> lines, Set<Integer> ignored,
            String riskPattern, String clearPattern) {
        Pattern risk = Pattern.compile("^(?:" + riskPattern + ")$", Pattern.CASE_INSENSITIVE);
        Pattern clear = Pattern.compile("^(?:" + clearPattern + ")$", Pattern.CASE_INSENSITIVE);
        Integer lastRisk = null;
        for (int i = 0; i < lines.size(); i++) {
            if (ignored.contains(i)) continue;
            String line = lines.get(i).trim();
            if (risk.matcher(line).matches()) lastRisk = i + 1;
            else if (clear.matcher(line).matches()) lastRisk = null;
        }
        List<Integer> found = new ArrayList<>();
        if (lastRisk != null) found.add(lastRisk);
        return found;
    }

    private static List<Integer> scopedEvidenceLines(List<String> lines, Set<Integer> ignored,
            List<String> blockPaths, String scope, String patternText) {
        Pattern pattern = Pattern.compile("^(?:" + patternText + ")$", Pattern.CASE_INSENSITIVE);
        List<Integer> found = new ArrayList<>();
        for (int i = 0; i < lines.size(); i++) {
            if (ignored.contains(i)) continue;
            if (!blockPaths.get(i).startsWith(scope.toLowerCase(Locale.ROOT))) continue;
            if (pattern.matcher(lines.get(i).trim()).matches()) found.add(i + 1);
        }
        return found;
    }

    /** Only the final allowaccess directive for each interface determines effective management access. */
    private static List<Integer> fortiosAllowaccessLines(List<String> lines, Set<Integer> ignored,
            List<String> blockPaths, String token) {
        Pattern allow = Pattern.compile("(?i)^set\\s+allowaccess\\s+(.+)$");
        Map<String, Integer> lastLine = new LinkedHashMap<>();
        Map<String, Set<String>> lastTokens = new LinkedHashMap<>();
        for (int i = 0; i < lines.size(); i++) {
            if (ignored.contains(i)) continue;
            if (!blockPaths.get(i).startsWith("config system interface")) continue;
            Matcher matcher = allow.matcher(lines.get(i).trim());
            if (!matcher.matches()) continue;
            String block = blockPaths.get(i);
            Set<String> tokens = new HashSet<>();
            for (String value : matcher.group(1).trim().split("\\s+")) tokens.add(value.toLowerCase(Locale.ROOT));
            lastLine.put(block, i + 1);
            lastTokens.put(block, tokens);
        }
        List<Integer> found = new ArrayList<>();
        for (Map.Entry<String, Set<String>> entry : lastTokens.entrySet()) {
            if (entry.getValue().contains(token.toLowerCase(Locale.ROOT))) found.add(lastLine.get(entry.getKey()));
        }
        Collections.sort(found);
        return found;
    }

    private static List<Integer> fortiosPlaintextPasswordLines(List<String> lines, Set<Integer> ignored,
            List<String> blockPaths) {
        Pattern password = Pattern.compile("(?i)^set\\s+password\\s+(\\S+)\\s*$");
        List<Integer> found = new ArrayList<>();
        for (int i = 0; i < lines.size(); i++) {
            if (ignored.contains(i)) continue;
            if (!blockPaths.get(i).startsWith("config system admin")) continue;
            Matcher matcher = password.matcher(lines.get(i).trim());
            if (!matcher.matches()) continue;
            String value = matcher.group(1);
            if (value.regionMatches(true, 0, "ENC", 0, 3)
                    || value.regionMatches(true, 0, "SHA", 0, 3)
                    || value.startsWith("$")) continue;
            found.add(i + 1);
        }
        return found;
    }
}

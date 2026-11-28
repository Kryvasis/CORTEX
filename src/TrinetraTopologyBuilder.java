import java.util.*;

/** Solid topology + blast path: exact subnets, posture, exposed_via paths. */
public class TrinetraTopologyBuilder {
    public static String subnetFor(String ip, String mask) {
        if (ip == null || ip.isBlank()) return "";
        String[] p = ip.trim().split("\\.");
        if (p.length != 4) return "";
        try {
            int[] oct = new int[4];
            for (int i = 0; i < 4; i++) { oct[i] = Integer.parseInt(p[i]); if (oct[i] < 0 || oct[i] > 255) return ""; }
            int prefix;
            if (mask == null || mask.isBlank()) prefix = 24;
            else if (mask.trim().matches("\\d+")) prefix = Integer.parseInt(mask.trim());
            else {
                String[] mp = mask.trim().split("\\.");
                if (mp.length != 4) return "";
                int bits = 0;
                for (String s : mp) { int v = Integer.parseInt(s); bits += Integer.bitCount(v); }
                prefix = bits;
            }
            if (prefix < 0 || prefix > 32) prefix = 24;
            int ipInt = (oct[0] << 24) | (oct[1] << 16) | (oct[2] << 8) | oct[3];
            int maskInt = prefix == 0 ? 0 : (int) (0xFFFFFFFFL << (32 - prefix));
            int net = ipInt & maskInt;
            return String.format("%d.%d.%d.%d/%d", (net >>> 24) & 0xFF, (net >>> 16) & 0xFF, (net >>> 8) & 0xFF, net & 0xFF, prefix);
        } catch (Exception e) { return ""; }
    }

    private static String subnet24Fallback(String ip) {
        if (ip == null) return "";
        String[] p = ip.trim().split("\\.");
        if (p.length != 4) return "";
        return p[0] + "." + p[1] + "." + p[2] + ".0/24";
    }

    public static Map<String, Object> build(String session) {
        String san = TrinetraCommon.sanitizeName(session);
        Map<String, SecurityBaseline> bases = TrinetraSession.getAllDeviceBaselines(san);
        List<Map<String, Object>> results = TrinetraSession.getActiveNormalizedResults(san);
        Map<String, int[]> posture = new LinkedHashMap<>(); // device -> [pass,total]
        Map<String, Set<String>> fails = new LinkedHashMap<>();
        for (Map<String, Object> r : results) {
            String did = TrinetraCommon.getString(r, "device_id", "");
            String v = TrinetraCommon.getString(r, "normalized_result", "").toLowerCase(Locale.ROOT);
            String tid = TrinetraCommon.getString(r, "test_id", "");
            int[] acc = posture.computeIfAbsent(did, k -> new int[2]);
            acc[1]++;
            if ("pass".equals(v)) acc[0]++;
            if ("fail".equals(v)) fails.computeIfAbsent(did, k -> new LinkedHashSet<>()).add(tid.toUpperCase(Locale.ROOT));
        }
        List<Map<String, Object>> nodes = new ArrayList<>();
        Map<String, List<String>> subnetMembers = new LinkedHashMap<>();
        for (Map.Entry<String, SecurityBaseline> e : bases.entrySet()) {
            String did = e.getKey(); SecurityBaseline b = e.getValue();
            List<Map<String, Object>> ifs = new ArrayList<>();
            for (SecurityBaseline.InterfaceInfo ii : b.interfaces) {
                String sn = subnetFor(ii.ip, ii.mask);
                if (sn.isEmpty() && !ii.ip.isEmpty()) sn = subnet24Fallback(ii.ip);
                if (!sn.isEmpty()) subnetMembers.computeIfAbsent(sn, k -> new ArrayList<>()).add(did + ":" + ii.name);
                Map<String, Object> im = new LinkedHashMap<>();
                im.put("name", ii.name); im.put("ip", ii.ip); im.put("mask", ii.mask);
                im.put("allowaccess", new ArrayList<>(ii.allowaccess)); im.put("subnet", sn);
                im.put("evidence", new ArrayList<>(ii.evidence));
                ifs.add(im);
            }
            int[] pc = posture.getOrDefault(did, new int[]{0, 0});
            double rate = pc[1] == 0 ? -1 : Math.round(pc[0] * 1000.0 / pc[1]) / 10.0;
            Map<String, Object> n = new LinkedHashMap<>();
            n.put("device_id", did); n.put("vendor", b.vendor); n.put("hostname", b.hostname);
            n.put("interfaces", ifs); n.put("pass_rate", rate);
            n.put("failed_controls", new ArrayList<>(fails.getOrDefault(did, Set.of())));
            n.put("acl_count", b.acl.entries.size());
            nodes.add(n);
        }
        List<Map<String, Object>> edges = new ArrayList<>();
        for (Map.Entry<String, List<String>> se : subnetMembers.entrySet()) {
            Set<String> devs = new LinkedHashSet<>();
            for (String s : se.getValue()) devs.add(s.split(":")[0]);
            if (devs.size() < 2) continue;
            List<String> dl = new ArrayList<>(devs);
            for (int i = 0; i < dl.size(); i++) for (int j = i + 1; j < dl.size(); j++) {
                Map<String, Object> ed = new LinkedHashMap<>();
                ed.put("a", dl.get(i)); ed.put("b", dl.get(j));
                ed.put("subnet", se.getKey()); ed.put("via", "same-subnet from interface IP/mask (config evidence, not live LLDP)");
                List<String> members = new ArrayList<>();
                for (String s : se.getValue()) if (s.startsWith(dl.get(i) + ":") || s.startsWith(dl.get(j) + ":")) members.add(s);
                ed.put("members", members);
                edges.add(ed);
            }
        }
        // neighbor edges from CDP/LLDP route signals (dst=neighbor:X, nexthop=local-if)
        java.util.Map<String, SecurityBaseline> _bases = TrinetraSession.getAllDeviceBaselines(san);
        java.util.Map<String, String> hostToDev = new java.util.LinkedHashMap<>();
        for (java.util.Map.Entry<String, SecurityBaseline> _e : _bases.entrySet()) {
            if (_e.getValue().hostname != null && !_e.getValue().hostname.isBlank())
                hostToDev.put(_e.getValue().hostname.toLowerCase(java.util.Locale.ROOT), _e.getKey());
        }
        for (java.util.Map.Entry<String, SecurityBaseline> _e : _bases.entrySet()) {
            for (SecurityBaseline.RouteInfo ri : _e.getValue().routes) {
                if (ri.dst != null && ri.dst.startsWith("neighbor:")) {
                    String nbr = ri.dst.substring("neighbor:".length()).replaceAll("[^A-Za-z0-9._-]+.*$","").trim();
                    String target = hostToDev.getOrDefault(nbr.toLowerCase(java.util.Locale.ROOT), nbr);
                    boolean known = _bases.containsKey(target);
                    java.util.Map<String, Object> ed = new java.util.LinkedHashMap<>();
                    ed.put("a", _e.getKey()); ed.put("b", known ? target : nbr);
                    ed.put("subnet", ""); ed.put("via", "cdp/lldp neighbor " + ri.nexthop + " (config evidence)");
                    ed.put("members", java.util.List.of(_e.getKey() + ":" + ri.nexthop));
                    ed.put("unresolved", !known);
                    edges.add(ed);
                }
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("nodes", nodes); out.put("edges", edges);
        out.put("basis", "Exact subnets from interface IP+mask; posture from recorded normalized_results. No live discovery.");
        out.put("assessment_scope", "Subnet co-membership + ACL/permit exposure paths; not a live reachability proof");
        return out;
    }

    /** Full blast path: interface -> ACL/permit or global VTY -> failing control, with route hops. */
    public static List<Map<String, Object>> blastPaths(SecurityBaseline b, String vcode) {
        return blastPaths(b, vcode, null);
    }

    public static List<Map<String, Object>> blastPaths(SecurityBaseline b, String vcode, Map<String, SecurityBaseline> allBases) {
        List<Map<String, Object>> paths = new ArrayList<>();
        if (b == null) return paths;
        String vc = vcode == null ? "" : vcode.toUpperCase(Locale.ROOT);
        boolean wantsTelnet = Set.of("V-003", "V-071").contains(vc);
        boolean wantsHttp = Set.of("V-003", "V-071").contains(vc);
        boolean wantsSnmp = Set.of("V-003", "V-057").contains(vc);
        boolean wantsSg = Set.of("V-108").contains(vc);
        // 1) per-interface allowaccess: only INSECURE tokens (telnet, plain http).
        // https/ssh-only interfaces are the hardened pattern and must never be listed.
        for (SecurityBaseline.InterfaceInfo ii : b.interfaces) {
            boolean hit = (wantsTelnet && ii.allowaccess.contains("telnet"))
                || (wantsHttp && ii.allowaccess.contains("http"));
            if (hit) {
                Map<String, Object> p = new LinkedHashMap<>();
                p.put("interface", ii.name); p.put("ip", ii.ip);
                p.put("via", "allowaccess " + String.join(",", ii.allowaccess));
                p.put("effect", vc + " exposed on " + ii.name);
                p.put("evidence", new ArrayList<>(ii.evidence));
                p.put("exposed_via", exposedVia(ii.name, ii.ip, b));
                p.put("sensitive", isSensitiveInterface(ii, allBases));
                paths.add(p);
            }
        }
        // 2) ACL permits: extended permit tcp any ... eq 23/80/161 or any-any
        for (SecurityBaseline.Acl.AclEntry ae : b.acl.entries) {
            if (!"permit".equalsIgnoreCase(ae.action)) continue;
            String port = ae.proto != null ? ae.proto + " " + ae.port : ae.port;
            boolean telnetPort = "23".equals(ae.port) || "telnet".equalsIgnoreCase(ae.port) || (ae.port != null && ae.port.contains("23"));
            boolean httpPort = "80".equals(ae.port) || "www".equalsIgnoreCase(ae.port) || "443".equals(ae.port);
            boolean anyAny = (ae.src.contains("any") && ae.dst.contains("any"));
            boolean hit = (wantsTelnet && (telnetPort || anyAny)) || (wantsHttp && (httpPort || anyAny)) || (wantsSnmp && anyAny);
            if (hit) {
                Map<String, Object> p = new LinkedHashMap<>();
                p.put("interface", ae.iface.isEmpty() ? "(unbound ACL)" : ae.iface);
                p.put("acl", ae.name); p.put("rule", ae.action + " " + ae.proto + " src=" + ae.src + " dst=" + ae.dst + " port=" + ae.port);
                p.put("via", "ACL permit" + (anyAny ? " any-any" : ""));
                p.put("effect", vc + " reachable via " + ae.name);
                p.put("evidence", ae.evidence);
                p.put("exposed_via", exposedVia(ae.iface.isEmpty() ? "(unbound ACL)" : ae.iface, "", b));
                p.put("sensitive", anyAny);
                paths.add(p);
            }
        }
        // 2b) AWS security-group open ingress (V-108): 0.0.0.0/0 on sensitive ports
        if (wantsSg && Boolean.TRUE.equals(b.networkSegmentation.publicSensitiveIngress)) {
            String sg = (b.hostname == null || b.hostname.isEmpty()) ? "(security group)" : b.hostname;
            for (String ev : b.networkSegmentation.evidence) {
                Map<String, Object> p = new LinkedHashMap<>();
                p.put("interface", sg);
                p.put("acl", sg); p.put("rule", ev);
                p.put("via", "SG ingress open to 0.0.0.0/0");
                p.put("effect", vc + " reachable via " + sg);
                p.put("evidence", ev);
                p.put("exposed_via", new ArrayList<>(java.util.List.of(sg, "subnet " + ("0.0.0.0/0"))));
                p.put("sensitive", true);
                paths.add(p);
                if (paths.size() >= 5) break;
            }
            if (paths.isEmpty()) {
                Map<String, Object> p = new LinkedHashMap<>();
                p.put("interface", sg);
                p.put("via", "SG ingress open to 0.0.0.0/0");
                p.put("effect", vc + " reachable via " + sg);
                p.put("evidence", new ArrayList<>());
                p.put("exposed_via", new ArrayList<>(java.util.List.of(sg)));
                p.put("sensitive", true);
                paths.add(p);
            }
        }
        // 3) global VTY/device-level: all L3 interfaces share exposure; excerpts without interfaces still get one global path
        if (paths.isEmpty()) {
            boolean devFail = (wantsTelnet && Boolean.TRUE.equals(b.managementPlane.telnetEnabled))
                || (wantsHttp && Boolean.TRUE.equals(b.managementPlane.httpEnabled))
                || (wantsSnmp && !b.snmp.communities.isEmpty());
            if (devFail) {
                boolean anyL3 = false;
                for (SecurityBaseline.InterfaceInfo ii : b.interfaces) {
                    if (ii.ip.isEmpty()) continue;
                    anyL3 = true;
                    Map<String, Object> p = new LinkedHashMap<>();
                    p.put("interface", ii.name); p.put("ip", ii.ip);
                    p.put("via", "global VTY/service (no per-interface deny recorded)");
                    p.put("effect", vc + " exposed on all L3 interfaces");
                    p.put("evidence", new ArrayList<>(ii.evidence));
                    p.put("exposed_via", exposedVia(ii.name, ii.ip, b));
                    p.put("sensitive", isSensitiveInterface(ii, allBases));
                    paths.add(p);
                    if (paths.size() >= 5) break;
                }
                if (!anyL3) {
                    Map<String, Object> p = new LinkedHashMap<>();
                    p.put("interface", "(global VTY/service)");
                    p.put("ip", "");
                    String ev = "";
                    if (vc.equals("V-057") && !b.snmp.communities.isEmpty() && !b.snmp.communities.get(0).evidence.isEmpty()) ev = String.valueOf(b.snmp.communities.get(0).evidence.get(0));
                    else if (!b.managementPlane.telnetEvidence.isEmpty()) ev = String.valueOf(b.managementPlane.telnetEvidence.get(0));
                    else if (!b.managementPlane.httpEvidence.isEmpty()) ev = String.valueOf(b.managementPlane.httpEvidence.get(0));
                    else if (!b.evidenceLines.isEmpty()) ev = String.valueOf(b.evidenceLines.get(0));
                    p.put("via", "device-level insecure directive (excerpt has no L3 interface block)");
                    p.put("effect", vc + " exposed via management plane");
                    p.put("evidence", ev.isEmpty() ? new ArrayList<>() : new ArrayList<>(java.util.List.of(ev)));
                    p.put("exposed_via", new ArrayList<>(java.util.List.of("management-plane")));
                    p.put("sensitive", true);
                    paths.add(p);
                }
            }
        }
        return paths;
    }

    static List<String> exposedVia(String iface, String ip, SecurityBaseline b) {
        List<String> via = new ArrayList<>();
        String start = iface + (ip == null || ip.isEmpty() ? "" : " (" + ip + ")");
        via.add(start);
        if (b != null) {
            String mySubnet = "";
            for (SecurityBaseline.InterfaceInfo ii : b.interfaces) {
                if (ii.name.equals(iface) && ii.ip != null && !ii.ip.isEmpty()) { mySubnet = subnetFor(ii.ip, ii.mask); break; }
            }
            // one-hop static routes whose nexthop sits in our subnet or matches our IP
            for (SecurityBaseline.RouteInfo ri : b.routes) {
                if (ri.dst == null || ri.dst.startsWith("neighbor:")) continue;
                String nh = ri.nexthop == null ? "" : ri.nexthop.trim().split("\\s+")[0];
                boolean sameNet = false;
                if (!mySubnet.isEmpty() && nh.matches("\\d+\\.\\d+\\.\\d+\\.\\d+")) { int dot = nh.lastIndexOf('.'); if (dot > 0) sameNet = mySubnet.startsWith(nh.substring(0, dot) + "."); }
                boolean isNh = ip != null && !ip.isEmpty() && ip.equals(nh);
                if (sameNet || isNh) {
                    via.add("route " + ri.dst + " via " + nh);
                    if (via.size() >= 4) break;
                }
            }
            if (!mySubnet.isEmpty()) via.add("subnet " + mySubnet);
        }
        return via;
    }

    static boolean isSensitiveInterface(SecurityBaseline.InterfaceInfo ii, Map<String, SecurityBaseline> allBases) {
        if (ii.allowaccess.contains("telnet") || ii.allowaccess.contains("http")) return true;
        if (ii.ip != null && !ii.ip.isEmpty()) {
            String sn = subnetFor(ii.ip, ii.mask);
            // /24 or smaller with few hosts + management service = sensitive by default
            if (sn.endsWith("/24") || sn.endsWith("/25") || sn.endsWith("/26")) return true;
        }
        return false;
    }

    public static List<String> exposedInterfaces(SecurityBaseline b, String vcode) {        List<String> out = new ArrayList<>();
        for (Map<String, Object> p : blastPaths(b, vcode)) {
            String s = String.valueOf(p.getOrDefault("interface", ""));
            if (!s.isEmpty() && !out.contains(s)) out.add(s);
        }
        return out;
    }
}

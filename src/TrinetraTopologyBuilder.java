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

    /** Well-known service names and ports used by the UI legend and hints. */
    private static final String[][] PROTOCOL_CATALOG = {
        {"CDP", "Data link", "Neighbor advertisement (config text, not a live frame)"},
        {"LLDP", "Data link", "Neighbor advertisement (config text, not a live frame)"},
        {"IPv4", "Network", "Subnet inferred from interface IP and mask"},
        {"SSH", "TCP 22", "Encrypted management transport"},
        {"Telnet", "TCP 23", "Clear-text management transport"},
        {"HTTP", "TCP 80", "Clear-text management transport"},
        {"HTTPS", "TCP 443", "TLS management transport"},
        {"SNMP", "UDP 161", "Network management protocol"},
        {"Syslog", "UDP 514", "Remote logging transport"},
        {"NTP", "UDP 123", "Time synchronization"},
        {"OSPF", "IP 89", "Interior routing protocol"},
        {"BGP", "TCP 179", "Exterior routing protocol"},
        {"ICMP", "IP 1", "Diagnostics and reachability"},
    };

    private static String protocolFromEvidence(String evidence) {
        String t = String.valueOf(evidence == null ? "" : evidence).toLowerCase(Locale.ROOT);
        if (t.contains("telnet")) return "Telnet / TCP 23";
        if (t.contains("https") || t.contains("tls")) return "HTTPS / TCP 443";
        if (t.contains("http")) return "HTTP / TCP 80";
        if (t.contains("snmp")) return "SNMP / UDP 161";
        if (t.contains("ssh")) return "SSH / TCP 22";
        if (t.contains("syslog")) return "Syslog / UDP 514";
        if (t.contains("ntp")) return "NTP / UDP 123";
        if (t.contains("ospf")) return "OSPF / IP 89";
        if (t.contains("bgp")) return "BGP / TCP 179";
        if (t.contains("icmp")) return "ICMP / IP 1";
        if (t.contains("cdp")) return "CDP (data link)";
        if (t.contains("lldp")) return "LLDP (data link)";
        if (t.contains("tcp")) return "TCP";
        if (t.contains("udp")) return "UDP";
        return "";
    }

    private static String serviceFromToken(String token) {
        String t = String.valueOf(token == null ? "" : token).trim().toLowerCase(Locale.ROOT);
        if (t.isEmpty()) return "";
        if (t.contains("telnet") || t.equals("23")) return "Telnet / TCP 23";
        if (t.contains("https") || t.equals("443")) return "HTTPS / TCP 443";
        if (t.contains("http") || t.equals("80") || t.equals("www")) return "HTTP / TCP 80";
        if (t.contains("snmp") || t.equals("161")) return "SNMP / UDP 161";
        if (t.contains("ssh") || t.equals("22")) return "SSH / TCP 22";
        if (t.contains("syslog") || t.equals("514")) return "Syslog / UDP 514";
        if (t.contains("ntp") || t.equals("123")) return "NTP / UDP 123";
        if (t.contains("ospf")) return "OSPF / IP 89";
        if (t.contains("bgp") || t.equals("179")) return "BGP / TCP 179";
        if (t.contains("icmp")) return "ICMP / IP 1";
        if (t.equals("tcp")) return "TCP";
        if (t.equals("udp")) return "UDP";
        if (t.equals("ip")) return "IPv4";
        return token.trim();
    }

    private static String evidenceExcerpt(List<String> lines) {
        if (lines == null || lines.isEmpty()) return "";
        String s = String.valueOf(lines.get(0)).replaceAll("[\\r\\n\\t]+", " ").trim();
        return s.length() > 120 ? s.substring(0, 119) + "…" : s;
    }

    /** CDP detail tables can be recorded without the literal token "cdp". */
    private static String discoveryProtocol(String evidence) {
        String t = String.valueOf(evidence == null ? "" : evidence).toLowerCase(Locale.ROOT);
        if (t.contains("lldp")) return "LLDP";
        if (t.contains("cdp") || t.contains("device id") || t.contains("cisco discovery")) return "CDP";
        return "Discovery (CDP/LLDP)";
    }

    private static List<Map<String, Object>> protocolCatalog() {
        List<Map<String, Object>> catalog = new ArrayList<>();
        for (String[] row : PROTOCOL_CATALOG) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("protocol", row[0]);
            item.put("transport", row[1]);
            item.put("note", row[2]);
            catalog.add(item);
        }
        return catalog;
    }

    private static void addDeclaration(List<Map<String, Object>> out, Set<String> seen,
                                       String protocol, String scope, String detail, String evidence) {
        String key = protocol + "|" + scope + "|" + detail;
        if (!seen.add(key)) return;
        Map<String, Object> d = new LinkedHashMap<>();
        d.put("protocol", protocol);
        d.put("scope", scope);
        d.put("detail", detail);
        d.put("evidence", evidence == null ? "" : evidence);
        out.add(d);
    }

    /** Only protocols recorded in the parsed configuration are declared. */
    private static List<Map<String, Object>> declaredProtocols(SecurityBaseline b) {
        List<Map<String, Object>> out = new ArrayList<>();
        if (b == null) return out;
        Set<String> seen = new LinkedHashSet<>();
        SecurityBaseline.ManagementPlane mp = b.managementPlane;
        if (Boolean.TRUE.equals(mp.sshEnabled)) {
            addDeclaration(out, seen, "SSH", "management",
                "SSHv" + (mp.sshVersion == null || mp.sshVersion.isBlank() ? "version not recorded" : mp.sshVersion),
                evidenceExcerpt(mp.sshEvidence));
        }
        if (Boolean.TRUE.equals(mp.telnetEnabled)) {
            addDeclaration(out, seen, "Telnet", "management", "Clear-text VTY/service access",
                evidenceExcerpt(mp.telnetEvidence));
        }
        if (Boolean.TRUE.equals(mp.httpEnabled)) {
            addDeclaration(out, seen, Boolean.TRUE.equals(mp.httpSecureOnly) ? "HTTPS" : "HTTP",
                "management", Boolean.TRUE.equals(mp.httpSecureOnly) ? "HTTPS-only management" : "Plain HTTP management",
                evidenceExcerpt(mp.httpEvidence));
        }
        for (String version : b.snmp.versions) {
            addDeclaration(out, seen, "SNMP", "management", "SNMP " + version + " declared", "");
        }
        if (!b.snmp.communities.isEmpty()) {
            addDeclaration(out, seen, "SNMP", "management",
                b.snmp.communities.size() + " community string(s) declared",
                evidenceExcerpt(b.snmp.communities.get(0).evidence));
        }
        if (Boolean.TRUE.equals(b.logging.enabled) || !b.logging.hosts.isEmpty()) {
            addDeclaration(out, seen, "Syslog", "logging",
                b.logging.hosts.isEmpty() ? "Remote logging enabled" : "Remote logging to " + String.join(", ", b.logging.hosts),
                evidenceExcerpt(b.logging.evidence));
        }
        for (SecurityBaseline.InterfaceInfo ii : b.interfaces) {
            for (String allow : ii.allowaccess) {
                String service = serviceFromToken(allow);
                if (!service.isEmpty()) {
                    addDeclaration(out, seen, service, "interface " + ii.name,
                        "allowaccess includes " + allow, evidenceExcerpt(ii.evidence));
                }
            }
        }
        for (SecurityBaseline.Acl.AclEntry ae : b.acl.entries) {
            String service = serviceFromToken(ae.port);
            if (service.isEmpty()) service = serviceFromToken(ae.proto);
            if (service.isEmpty()) continue;
            String detail = ae.action + " " + ae.proto + " src=" + ae.src + " dst=" + ae.dst
                + (ae.port == null || ae.port.isBlank() ? "" : " port=" + ae.port);
            addDeclaration(out, seen, service, "acl " + ae.name, detail, ae.evidence);
        }
        for (SecurityBaseline.RouteInfo ri : b.routes) {
            String dst = ri.dst == null ? "" : ri.dst;
            if (dst.startsWith("neighbor:")) {
                String discovery = discoveryProtocol(ri.evidence);
                addDeclaration(out, seen, discovery, "discovery",
                    "Neighbor " + dst.substring("neighbor:".length()) + " via " + ri.nexthop, ri.evidence);
            } else if (!dst.isBlank()) {
                addDeclaration(out, seen, "IPv4", "route",
                    "Route " + dst + " via " + ri.nexthop + " (routing protocol not recorded)", ri.evidence);
            }
        }
        return out;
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
                List<String> ifProtocols = new ArrayList<>();
                for (String allow : ii.allowaccess) {
                    String service = serviceFromToken(allow);
                    if (!service.isEmpty() && !ifProtocols.contains(service)) ifProtocols.add(service);
                }
                im.put("declared_protocols", ifProtocols);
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
                ed.put("protocol", "IPv4");
                ed.put("protocol_detail", "Shared subnet inferred from interface IP/mask");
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
                    String discovery = discoveryProtocol(ri.evidence);
                    ed.put("a", _e.getKey()); ed.put("b", known ? target : nbr);
                    ed.put("subnet", ""); ed.put("via", "cdp/lldp neighbor " + ri.nexthop + " (config evidence)");
                    ed.put("protocol", discovery);
                    ed.put("protocol_detail", "Neighbor " + nbr + " advertised in configuration text");
                    ed.put("members", java.util.List.of(_e.getKey() + ":" + ri.nexthop));
                    ed.put("unresolved", !known);
                    edges.add(ed);
                }
            }
        }
        Map<String, Object> declarations = new LinkedHashMap<>();
        for (Map.Entry<String, SecurityBaseline> e : bases.entrySet()) {
            declarations.put(e.getKey(), declaredProtocols(e.getValue()));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("nodes", nodes); out.put("edges", edges);
        out.put("protocol_declarations", declarations);
        out.put("protocol_reference", protocolCatalog());
        out.put("protocol_basis", "Declared from parsed configuration evidence only; transport ports are well-known mappings, not observed traffic. No live discovery.");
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
                List<String> protos = new ArrayList<>();
                if (ii.allowaccess.contains("telnet")) protos.add("Telnet / TCP 23");
                if (ii.allowaccess.contains("http")) protos.add("HTTP / TCP 80");
                if (protos.isEmpty()) protos.add(serviceFromToken(vc.equals("V-057") ? "snmp" : "ip"));
                p.put("interface", ii.name); p.put("ip", ii.ip);
                p.put("protocol", String.join(" + ", protos));
                p.put("protocol_detail", "Interface allowaccess includes " + String.join(", ", ii.allowaccess));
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
            boolean telnetPort = "telnet".equalsIgnoreCase(ae.port) || portCovers(ae.port, 23);
            boolean httpPort = "80".equals(ae.port) || "www".equalsIgnoreCase(ae.port) || "443".equals(ae.port);
            boolean anyAny = (ae.src.contains("any") && ae.dst.contains("any"));
            boolean hit = (wantsTelnet && (telnetPort || anyAny)) || (wantsHttp && (httpPort || anyAny)) || (wantsSnmp && anyAny);
            if (hit) {
                Map<String, Object> p = new LinkedHashMap<>();
                String service = serviceFromToken(ae.port);
                if (service.isEmpty()) service = serviceFromToken(ae.proto);
                if (service.isEmpty()) service = anyAny ? "IPv4 / any" : "IPv4";
                p.put("interface", ae.iface.isEmpty() ? "(unbound ACL)" : ae.iface);
                p.put("acl", ae.name); p.put("rule", ae.action + " " + ae.proto + " src=" + ae.src + " dst=" + ae.dst + " port=" + ae.port);
                p.put("protocol", service);
                p.put("protocol_detail", "ACL " + ae.name + " " + ae.action + " " + ae.proto
                    + (ae.port == null || ae.port.isBlank() ? "" : " port " + ae.port));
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
            String sgProtocol = protocolFromEvidence(String.join(" ", b.networkSegmentation.evidence));
            if (sgProtocol.isEmpty()) sgProtocol = "IPv4";
            for (String ev : b.networkSegmentation.evidence) {
                Map<String, Object> p = new LinkedHashMap<>();
                p.put("interface", sg);
                p.put("acl", sg); p.put("rule", ev);
                p.put("protocol", sgProtocol);
                p.put("protocol_detail", "Cloud ingress from 0.0.0.0/0 on a sensitive port");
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
                p.put("protocol", sgProtocol);
                p.put("protocol_detail", "Cloud ingress from 0.0.0.0/0 on a sensitive port");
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
                String devProtocol = wantsTelnet && Boolean.TRUE.equals(b.managementPlane.telnetEnabled)
                    ? "Telnet / TCP 23"
                    : wantsHttp && Boolean.TRUE.equals(b.managementPlane.httpEnabled)
                        ? (Boolean.TRUE.equals(b.managementPlane.httpSecureOnly) ? "HTTPS / TCP 443" : "HTTP / TCP 80")
                        : "SNMP / UDP 161";
                boolean anyL3 = false;
                for (SecurityBaseline.InterfaceInfo ii : b.interfaces) {
                    if (ii.ip.isEmpty()) continue;
                    anyL3 = true;
                    Map<String, Object> p = new LinkedHashMap<>();
                    p.put("interface", ii.name); p.put("ip", ii.ip);
                    p.put("protocol", devProtocol);
                    p.put("protocol_detail", "Device-level management service without a per-interface deny");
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
                    p.put("protocol", devProtocol);
                    p.put("protocol_detail", "Device-level management service in a config excerpt without L3 blocks");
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

    /** True when a parsed ACL port ("23" or "20-25") includes the wanted port. */
    static boolean portCovers(String port, int wanted) {
        if (port == null) return false;
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("^(\\d{1,5})(?:-(\\d{1,5}))?$").matcher(port.trim());
        if (!m.matches()) return false;
        int low = Integer.parseInt(m.group(1));
        int high = m.group(2) == null ? low : Integer.parseInt(m.group(2));
        return low <= wanted && wanted <= high;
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

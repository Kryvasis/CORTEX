import java.util.*;
import java.util.regex.*;

/**
 * Cisco IOS / IOS-XE / NX-OS baseline adapter — parses CLI text into SecurityBaseline.
 * Handles explicit directive semantics; ignores comments, banners, and "no ..." remediation for insecure detection.
 */
public class CiscoBaselineAdapter {

    public static SecurityBaseline parse(String configContent, String rawVendor) {
        SecurityBaseline b = new SecurityBaseline();
        b.vendor = "Cisco";
        b.rawVendor = rawVendor != null ? rawVendor : "Cisco";
        if (configContent == null || configContent.isBlank()) return b;

        String[] rawLines = configContent.split("\\r?\\n", -1);

        // Pre-scan banner delimiters to exclude — must run before line filtering
        Set<Integer> bannerIgnored = new HashSet<>();
        String delimiter = null;
        for (int i = 0; i < rawLines.length; i++) {
            String t = rawLines[i].trim();
            if (delimiter != null) {
                bannerIgnored.add(i);
                if (t.contains(delimiter)) delimiter = null;
                continue;
            }
            Matcher m = Pattern.compile("(?i)^banner\\s+\\S+\\s+(.+)$").matcher(t);
            if (m.find()) {
                String text = m.group(1);
                String token = text.startsWith("^") && text.length() > 1 ? text.substring(0, 2) : text.substring(0, 1);
                if (!text.substring(token.length()).contains(token)) delimiter = token;
            }
        }

        List<String> lines = new ArrayList<>();
        List<Integer> lineNums = new ArrayList<>();
        for (int i = 0; i < rawLines.length; i++) {
            if (bannerIgnored.contains(i)) continue;
            String t = rawLines[i].trim();
            if (t.isEmpty() || t.startsWith("!") || t.startsWith("#")) continue;
            lines.add(t);
            lineNums.add(i + 1);
        }

        String curIface = null;
        Map<String, String> aclBind = new LinkedHashMap<>(); // aclName -> iface

        for (int idx = 0; idx < lines.size(); idx++) {
            String line = lines.get(idx);
            int num = lineNums.get(idx);
            String ll = line.toLowerCase(Locale.ROOT);
            String evidence = "L" + num + ": " + line;
            boolean isNo = ll.startsWith("no ");

            // Hostname + interfaces + routes (topology-lite)
            java.util.regex.Matcher mHost = java.util.regex.Pattern.compile("(?i)^hostname\\s+(\\S+)").matcher(line);
            if (mHost.find() && !isNo && b.hostname.isEmpty()) b.hostname = mHost.group(1);
            java.util.regex.Matcher mIf = java.util.regex.Pattern.compile("(?i)^interface\\s+(\\S+)").matcher(line);
            if (mIf.find() && !isNo) {
                curIface = mIf.group(1);
                SecurityBaseline.InterfaceInfo ii = new SecurityBaseline.InterfaceInfo();
                ii.name = curIface; ii.evidence.add(evidence);
                b.interfaces.add(ii);
            }
            java.util.regex.Matcher mIp = java.util.regex.Pattern.compile("(?i)^\\s*ip\\s+address\\s+(\\d+\\.\\d+\\.\\d+\\.\\d+)\\s+(\\d+\\.\\d+\\.\\d+\\.\\d+)").matcher(line);
            if (mIp.find() && !isNo && !b.interfaces.isEmpty()) {
                SecurityBaseline.InterfaceInfo last = b.interfaces.get(b.interfaces.size() - 1);
                if (last.ip.isEmpty()) { last.ip = mIp.group(1); last.mask = mIp.group(2); last.evidence.add(evidence); }
            }
            // Detail-table form: `Device ID: SWITCH2` / `Interface: Gi0/0, Port ID (outgoing port): Gi0/1`
            java.util.regex.Matcher mDevId = java.util.regex.Pattern.compile("(?i)^\\s*Device\\s+ID\\s*:\\s*(\\S+)").matcher(line);
            if (mDevId.find() && !isNo) {
                SecurityBaseline.RouteInfo rn = new SecurityBaseline.RouteInfo();
                rn.dst = "neighbor:" + mDevId.group(1); rn.nexthop = curIface != null ? curIface : "cdp/detail"; rn.evidence = evidence;
                b.routes.add(rn);
            }
            java.util.regex.Matcher mCdp = java.util.regex.Pattern.compile("(?i)(?:cdp|lldp).*?(?:neighbor|nbr)[^.\\n]*(\\S+)").matcher(line);
            if (mCdp.find() && !isNo) {
                java.util.regex.Matcher mLocalIf = java.util.regex.Pattern.compile("(?i)(?:interface|local\\s+interface|local\\s+port)\\s+(\\S+)").matcher(line);
                String localIf = mLocalIf.find() ? mLocalIf.group(1) : (curIface != null ? curIface : "");
                SecurityBaseline.RouteInfo rn = new SecurityBaseline.RouteInfo();
                rn.dst = "neighbor:" + mCdp.group(1); rn.nexthop = localIf.isEmpty() ? "cdp/lldp" : localIf; rn.evidence = evidence;
                b.routes.add(rn);
            }
            java.util.regex.Matcher mRoute = java.util.regex.Pattern.compile("(?i)^ip\\s+route\\s+(\\S+)\\s+(\\S+)\\s+(\\S+)").matcher(line);
            if (mRoute.find() && !isNo) {
                SecurityBaseline.RouteInfo r = new SecurityBaseline.RouteInfo();
                r.dst = mRoute.group(1) + " " + mRoute.group(2); r.nexthop = mRoute.group(3); r.evidence = evidence;
                b.routes.add(r);
            }

            // SSH version
            if (ll.matches(".*ip\\s+ssh\\s+version\\s+1\\b.*") && !isNo) {
                b.managementPlane.sshEnabled = true;
                b.managementPlane.sshVersion = "1";
                b.managementPlane.sshEvidence.clear();
                b.managementPlane.sshEvidence.add(evidence);
                b.evidenceLines.add(evidence);
            } else if (ll.matches(".*ip\\s+ssh\\s+version\\s+2\\b.*") && !isNo) {
                b.managementPlane.sshEnabled = true;
                b.managementPlane.sshVersion = "2";
                b.managementPlane.sshEvidence.clear();
                b.managementPlane.sshEvidence.add(evidence);
                b.evidenceLines.add(evidence);
            } else if (ll.contains("ip ssh") && !isNo && b.managementPlane.sshEnabled == null) {
                b.managementPlane.sshEnabled = true;
            }

            // Telnet transport
            if (ll.matches(".*transport\\s+input\\s+.*\\btelnet\\b.*") && !isNo) {
                b.managementPlane.telnetEnabled = true;
                b.managementPlane.telnetEvidence.clear();
                b.managementPlane.telnetEvidence.add(evidence);
                b.evidenceLines.add(evidence);
            } else if (ll.contains("transport input ssh") && !ll.contains("telnet")) {
                b.managementPlane.telnetEnabled = false;
                b.managementPlane.telnetEvidence.clear();
                b.managementPlane.telnetEvidence.add(evidence);
            }

            // HTTP
            if (ll.matches("^\\s*ip\\s+http\\s+server\\s*$") || ll.matches("^\\s*ip\\s+http\\s+server\\s+.*")) {
                if (isNo) {
                    if (b.managementPlane.httpEnabled == null || b.managementPlane.httpEnabled) {
                        b.managementPlane.httpEnabled = false;
                        b.managementPlane.httpEvidence.clear();
                        b.managementPlane.httpEvidence.add(evidence);
                    }
                } else {
                    b.managementPlane.httpEnabled = true;
                    b.managementPlane.httpEvidence.clear();
                    b.managementPlane.httpEvidence.add(evidence);
                    b.evidenceLines.add(evidence);
                }
            }
            if (ll.contains("ip http secure-server") && !isNo) {
                b.managementPlane.httpSecureOnly = true;
            }

            // Exec timeout
            Matcher mTimeout = Pattern.compile("exec-timeout\\s+(\\d+)\\s+(\\d+)", Pattern.CASE_INSENSITIVE).matcher(line);
            if (mTimeout.find()) {
                b.managementPlane.execTimeout = mTimeout.group(1) + " " + mTimeout.group(2);
                b.managementPlane.execTimeoutEvidence.clear();
                b.managementPlane.execTimeoutEvidence.add(evidence);
            }

            // Source route
            if (ll.matches("^\\s*ip\\s+source-route\\s*$")) {
                if (isNo) {
                    b.managementPlane.sourceRouteEnabled = false;
                    b.managementPlane.sourceRouteEvidence.clear();
                    b.managementPlane.sourceRouteEvidence.add(evidence);
                } else {
                    b.managementPlane.sourceRouteEnabled = true;
                    b.managementPlane.sourceRouteEvidence.clear();
                    b.managementPlane.sourceRouteEvidence.add(evidence);
                }
            }

            // Layer-2 trunk negotiation. Processed in source order so an
            // explicit later hardening command wins, matching IOS config
            // semantics for repeated interface directives.
            if (!isNo && (ll.matches(".*switchport\\s+mode\\s+dynamic\\s+(auto|desirable).*"))) {
                b.networkSegmentation.dynamicTrunkingEnabled = true;
                b.networkSegmentation.evidence.clear();
                b.networkSegmentation.evidence.add(evidence);
                b.evidenceLines.add(evidence);
            } else if (!isNo && (ll.matches(".*switchport\\s+nonegotiate.*")
                    || ll.matches(".*switchport\\s+mode\\s+access.*"))) {
                b.networkSegmentation.dynamicTrunkingEnabled = false;
                b.networkSegmentation.evidence.clear();
                b.networkSegmentation.evidence.add(evidence);
            }

            // AAA new-model
            if (ll.matches(".*aaa\\s+new-model\\b.*")) {
                if (isNo) {
                    b.authentication.aaaEnabled = false;
                } else {
                    b.authentication.aaaEnabled = true;
                    b.authentication.aaaEvidence.add(evidence);
                }
            }

            // Enable secret / password
            if (ll.matches(".*enable\\s+secret\\b.*") && !isNo) {
                b.authentication.hasEnableSecret = true;
                b.authentication.enableSecretEvidence.add(evidence);
                b.evidenceLines.add(evidence);
            }
            if (ll.matches("\\s*enable\\s+password\\b.*") && !isNo) {
                b.authentication.hasEnablePassword = true;
                b.authentication.enablePasswordEvidence.add(evidence);
                b.evidenceLines.add(evidence);
            }

            // Service password-encryption
            if (ll.matches(".*service\\s+password-encryption\\b.*")) {
                if (isNo) b.authentication.passwordEncryptionEnabled = false;
                else {
                    b.authentication.passwordEncryptionEnabled = true;
                    b.authentication.passwordEncryptionEvidence.add(evidence);
                }
            }

            // Username parsing
            Matcher mUser = Pattern.compile("(?i)^username\\s+(\\S+)\\s+.*").matcher(line);
            if (mUser.find() && !isNo) {
                String name = mUser.group(1);
                String authType = "unknown";
                String priv = null;
                Matcher mPriv = Pattern.compile("(?i)privilege\\s+(\\d+)").matcher(line);
                if (mPriv.find()) priv = mPriv.group(1);
                if (ll.contains(" secret ")) authType = "secret";
                else if (ll.contains(" password ")) authType = "password";
                else if (ll.contains("encrypted-password")) authType = "encrypted-password";
                SecurityBaseline.Authentication.User u = new SecurityBaseline.Authentication.User();
                u.name = name;
                u.authType = authType;
                u.privilege = priv != null ? priv : "";
                u.evidence.add(evidence);
                b.authentication.users.add(u);
                if (authType.equals("password")) b.evidenceLines.add(evidence);
            }

            // SNMP community
            Matcher mSnmp = Pattern.compile("(?i)snmp-server\\s+community\\s+(\\S+)(?:\\s+(\\S+))?.*").matcher(line);
            if (mSnmp.find() && !isNo) {
                String comm = mSnmp.group(1);
                SecurityBaseline.Snmp.Community c = new SecurityBaseline.Snmp.Community();
                c.name = comm;
                if ("public".equalsIgnoreCase(comm)) c.classification = "default-public";
                else if ("private".equalsIgnoreCase(comm)) c.classification = "default-private";
                else c.classification = "custom";
                c.evidence.add(evidence);
                b.snmp.communities.add(c);
                b.snmp.versions.add("2c");
                if (c.classification.startsWith("default-")) b.evidenceLines.add(evidence);
            }

            // Logging
            Matcher mLog = Pattern.compile("(?i)logging\\s+host\\s+(\\S+)").matcher(line);
            if (mLog.find() && !isNo) {
                b.logging.enabled = true;
                b.logging.hosts.add(mLog.group(1));
                b.logging.evidence.add(evidence);
                b.evidenceLines.add(evidence);
            }
            if (ll.matches(".*logging\\s+trap\\b.*") && !isNo) {
                b.logging.enabled = true;
                b.logging.evidence.add(evidence);
            }
            if (ll.matches("^\\s*no\\s+logging\\s+host.*")) {
                b.logging.enabled = false;
                b.logging.evidence.add(evidence);
            }

            // Cryptography — strong vs weak ciphers (CIS 4.1, NIST SC-13)
            // Weak: 3des, des, rc4, md5, null, export
            if (ll.contains("ssh server algorithm encryption") || ll.contains("ssh server algorithm mac") || ll.contains("ssl cipher") || ll.contains("tls cipher")) {
                if (ll.matches(".*(3des|des-cbc|rc4|md5|null|export).*")) {
                    b.cryptography.weakCiphersFound.add(line.trim());
                    b.cryptography.evidence.add(evidence);
                    b.cryptography.strongCryptoEnabled = false;
                    b.evidenceLines.add(evidence);
                }
                if (ll.matches(".*(aes128-ctr|aes256-ctr|aes128-gcm|aes256-gcm|chacha20).*")) {
                    b.cryptography.enabledCiphers.add(line.trim());
                    b.cryptography.evidence.add(evidence);
                    if (b.cryptography.weakCiphersFound.isEmpty()) b.cryptography.strongCryptoEnabled = true;
                }
                // TLS 1.2+
                if (ll.contains("tls1.2") || ll.contains("tls 1.2") || ll.contains("tlsv1.2")) {
                    b.cryptography.tls12OrHigher = true;
                    b.cryptography.tlsEvidence.add(evidence);
                }
            }
            if (ll.contains("ip ssh version 2") && !isNo) {
                b.cryptography.tls12OrHigher = true; // SSHv2 implies strong crypto baseline
                b.cryptography.tlsEvidence.add(evidence);
            }

            // ACLs — solid extended/standard parse with src/dst/port/proto + iface binding
            if (ll.matches("(?i)^access-list\\s+\\d+\\s+(permit|deny).*") || ll.matches("(?i)^ip\\s+access-list\\s+.*") || ll.contains("access-group") || ll.contains("access-class")) {
                // binding: ip access-group NAME in|out under current interface
                java.util.regex.Matcher mBind = java.util.regex.Pattern.compile("(?i)ip\\s+access-group\\s+(\\S+)\\s+(in|out)").matcher(line);
                if (mBind.find() && curIface != null && !isNo) aclBind.put(mBind.group(1), curIface);
                if (ll.matches("(?i)^access-list\\s+\\d+\\s+(permit|deny).*") && !isNo) {
                    SecurityBaseline.Acl.AclEntry e = new SecurityBaseline.Acl.AclEntry();
                    e.evidence = evidence;
                    java.util.regex.Matcher mAcl = java.util.regex.Pattern.compile("(?i)^access-list\\s+(\\S+)\\s+(permit|deny)\\s+(\\S+)(.*)$").matcher(line);
                    if (mAcl.find()) {
                        e.name = mAcl.group(1); e.action = mAcl.group(2).toLowerCase(java.util.Locale.ROOT);
                        String rest = mAcl.group(3) + mAcl.group(4);
                        String low = rest.toLowerCase(java.util.Locale.ROOT);
                        if (low.startsWith("tcp") || low.startsWith("udp") || low.startsWith("icmp") || low.startsWith("ip")) {
                            e.proto = low.split("\\s+")[0]; e.type = "extended";
                            // crude src/dst/port extraction: tokens after proto
                            String[] toks = rest.trim().split("\\s+");
                            // toks[0]=proto, then src spec, dst spec, optional port
                            if (toks.length >= 3) {
                                e.src = joinTokens(toks, 1, 3);
                                if (toks.length >= 4) e.dst = joinTokens(toks, 3, 6);
                                java.util.regex.Matcher mp = java.util.regex.Pattern.compile("(?i)\\beq\\s+(\\S+)").matcher(rest);
                                if (mp.find()) e.port = mp.group(1);
                                else { java.util.regex.Matcher mr = java.util.regex.Pattern.compile("(?i)range\\s+(\\S+)\\s+(\\S+)").matcher(rest); if (mr.find()) e.port = mr.group(1) + "-" + mr.group(2); }
                            }
                        } else {
                            e.type = "standard"; e.src = rest.trim();
                        }
                    } else { e.name = "acl"; e.type = "extended"; e.action = ll.contains("permit") ? "permit" : "deny"; }
                    e.iface = aclBind.getOrDefault(e.name, "");
                    b.acl.entries.add(e);
                    b.acl.evidence.add(evidence);
                    b.acl.hasGranularAcls = true;
                    if (ll.contains("permit ip") && ll.contains("any any") && !isNo) b.cryptography.evidence.add(evidence);
                } else if (!ll.contains("access-group") && !ll.contains("access-class")) {
                    SecurityBaseline.Acl.AclEntry e = new SecurityBaseline.Acl.AclEntry();
                    e.evidence = evidence; e.name = "acl"; e.type = "extended";
                    e.action = ll.contains("permit") ? "permit" : ll.contains("deny") ? "deny" : "unknown";
                    b.acl.entries.add(e); b.acl.evidence.add(evidence); b.acl.hasGranularAcls = true;
                } else { b.acl.hasGranularAcls = true; b.acl.evidence.add(evidence); }
            }
        }

        // Defaults where not observed: absence not a pass; leave null/empty
        // late-bind interfaces discovered after ACL definition
        for (SecurityBaseline.Acl.AclEntry ae : b.acl.entries) {
            if ((ae.iface == null || ae.iface.isEmpty()) && aclBind.containsKey(ae.name)) ae.iface = aclBind.get(ae.name);
            else if ((ae.iface == null || ae.iface.isEmpty()) && curIface != null && b.interfaces.size() == 1) ae.iface = b.interfaces.get(0).name;
        }
        return b;
    }

    private static String joinTokens(String[] toks, int from, int to) {
        StringBuilder sb = new StringBuilder();
        for (int i = from; i < Math.min(to, toks.length); i++) {
            if (sb.length() > 0) sb.append(" ");
            sb.append(toks[i]);
        }
        return sb.toString();
    }
}

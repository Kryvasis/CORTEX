import java.util.*;
import java.util.regex.*;

/**
 * Juniper JUNOS baseline adapter — parses "set system ..." CLI into SecurityBaseline.
 */
public class JuniperBaselineAdapter {

    public static SecurityBaseline parse(String configContent, String rawVendor) {
        SecurityBaseline b = new SecurityBaseline();
        b.vendor = "Juniper";
        b.rawVendor = rawVendor != null ? rawVendor : "Juniper";
        if (configContent == null || configContent.isBlank()) return b;

        String[] rawLines = configContent.split("\\r?\\n", -1);
        List<String> lines = new ArrayList<>();
        List<Integer> lineNums = new ArrayList<>();
        for (int i = 0; i < rawLines.length; i++) {
            String t = rawLines[i].trim();
            if (t.isEmpty() || t.startsWith("#")) continue;
            lines.add(t);
            lineNums.add(i + 1);
        }

        boolean explicitSshVersion = false;
        for (int idx = 0; idx < lines.size(); idx++) {
            String line = lines.get(idx);
            int num = lineNums.get(idx);
            String ll = line.toLowerCase(Locale.ROOT);
            String evidence = "L" + num + ": " + line;
            boolean isDelete = ll.startsWith("delete ");

            // Hostname + interfaces + firewall (solid)
            java.util.regex.Matcher mHost = java.util.regex.Pattern.compile("(?i)set\\s+system\\s+host-name\\s+(\\S+)").matcher(line);
            if (mHost.find() && !isDelete && b.hostname.isEmpty()) b.hostname = mHost.group(1);
            java.util.regex.Matcher mIfAddr = java.util.regex.Pattern.compile("(?i)set\\s+interfaces\\s+(\\S+)\\s+unit\\s+\\S+\\s+family\\s+inet\\s+address\\s+(\\d+\\.\\d+\\.\\d+\\.\\d+)/(\\d+)").matcher(line);
            if (mIfAddr.find() && !isDelete) {
                String ifn = mIfAddr.group(1); String ip = mIfAddr.group(2); String pfx = mIfAddr.group(3);
                SecurityBaseline.InterfaceInfo found = null;
                for (SecurityBaseline.InterfaceInfo ii : b.interfaces) if (ii.name.equals(ifn)) { found = ii; break; }
                if (found == null) { found = new SecurityBaseline.InterfaceInfo(); found.name = ifn; b.interfaces.add(found); }
                found.ip = ip; found.mask = pfx; found.evidence.add(evidence);
            }
            // firewall filter term: set firewall family inet filter NAME term T from ... / then accept|discard + port
            java.util.regex.Matcher mFw = java.util.regex.Pattern.compile("(?i)set\\s+firewall\\s+family\\s+inet\\s+filter\\s+(\\S+)\\s+term\\s+(\\S+)\\s+(from|then)\\s+(.*)").matcher(line);
            if (mFw.find() && !isDelete) {
                String fname = mFw.group(1) + ":" + mFw.group(2);
                boolean exists = false;
                for (SecurityBaseline.Acl.AclEntry ae : b.acl.entries) if (fname.equals(ae.name)) { exists = true; break; }
                if (!exists) {
                    SecurityBaseline.Acl.AclEntry ae = new SecurityBaseline.Acl.AclEntry();
                    ae.name = fname; ae.type = "extended"; ae.action = "unknown"; ae.evidence = evidence;
                    b.acl.entries.add(ae); b.acl.hasGranularAcls = true; b.acl.evidence.add(evidence);
                }
            }
            java.util.regex.Matcher mFwAct = java.util.regex.Pattern.compile("(?i)set\\s+firewall\\s+family\\s+inet\\s+filter\\s+(\\S+)\\s+term\\s+(\\S+)\\s+then\\s+(accept|discard|reject)").matcher(line);
            if (mFwAct.find() && !isDelete) {
                String fname = mFwAct.group(1) + ":" + mFwAct.group(2);
                for (SecurityBaseline.Acl.AclEntry ae : b.acl.entries) if (fname.equals(ae.name)) {
                    ae.action = mFwAct.group(3).equalsIgnoreCase("accept") ? "permit" : "deny";
                    ae.evidence = evidence;
                }
            }
            java.util.regex.Matcher mFwPort = java.util.regex.Pattern.compile("(?i)destination-port\\s+(\\S+)").matcher(line);
            if (mFwPort.find() && !isDelete) {
                // attach to most recent filter entry in this session parse
                if (!b.acl.entries.isEmpty()) {
                    SecurityBaseline.Acl.AclEntry last = b.acl.entries.get(b.acl.entries.size() - 1);
                    if (last.port.isEmpty()) last.port = mFwPort.group(1);
                }
            }

            // LLDP/CDP neighbors (solid topology signal)
            java.util.regex.Matcher mNbr = java.util.regex.Pattern.compile("(?i)(?:lldp|cdp).*?neighbor[^\\n]*?(\\S+)").matcher(line);
            if (mNbr.find() && !isDelete) {
                SecurityBaseline.RouteInfo rn = new SecurityBaseline.RouteInfo();
                rn.dst = "neighbor:" + mNbr.group(1); rn.nexthop = "lldp"; rn.evidence = evidence;
                b.routes.add(rn);
            }

            // SSH service. Only a protocol-version statement may set an explicit
            // version; sibling ssh statements (root-login, rate-limit, ...)
            // must never overwrite it with the platform default.
            if (ll.contains("system services ssh")) {
                boolean versionLine = ll.contains("protocol-version");
                if (isDelete) {
                    if (ll.matches("delete\\s+system\\s+services\\s+ssh")) {
                        b.managementPlane.sshEnabled = false;
                        b.managementPlane.sshVersion = null;
                        explicitSshVersion = false;
                        b.managementPlane.sshEvidence.clear();
                        b.managementPlane.sshEvidence.add(evidence);
                    }
                } else {
                    b.managementPlane.sshEnabled = true;
                    String version = ll.contains("protocol-version v1") ? "1"
                        : ll.contains("protocol-version v2") ? "2" : null;
                    if (versionLine && version != null) {
                        explicitSshVersion = true;
                        b.managementPlane.sshVersion = version;
                        b.managementPlane.sshEvidence.clear();
                        b.managementPlane.sshEvidence.add(evidence);
                        if ("1".equals(version)) b.evidenceLines.add(evidence);
                    } else if (!explicitSshVersion) {
                        b.managementPlane.sshVersion = "2"; // default v2 when just enabled
                        b.managementPlane.sshEvidence.clear();
                        b.managementPlane.sshEvidence.add(evidence);
                    }
                }
            }

            // Telnet service
            if (ll.contains("system services telnet")) {
                if (isDelete) {
                    b.managementPlane.telnetEnabled = false;
                    b.managementPlane.telnetEvidence.clear();
                    b.managementPlane.telnetEvidence.add(evidence);
                } else {
                    b.managementPlane.telnetEnabled = true;
                    b.managementPlane.telnetEvidence.clear();
                    b.managementPlane.telnetEvidence.add(evidence);
                    b.evidenceLines.add(evidence);
                }
            }

            // HTTP — JUNOS typically via "set system services web-management"
            if (ll.contains("system services web-management") && ll.contains("http")) {
                if (isDelete) {
                    b.managementPlane.httpEnabled = false;
                    b.managementPlane.httpEvidence.clear();
                    b.managementPlane.httpEvidence.add(evidence);
                }
                else {
                    b.managementPlane.httpEnabled = true;
                    b.managementPlane.httpEvidence.clear();
                    b.managementPlane.httpEvidence.add(evidence);
                    b.evidenceLines.add(evidence);
                }
            }

            // Exec timeout — JUNOS idle-timeout
            Matcher mIdle = Pattern.compile("idle-timeout\\s+(\\d+)", Pattern.CASE_INSENSITIVE).matcher(line);
            if (mIdle.find()) {
                b.managementPlane.execTimeout = mIdle.group(1);
                b.managementPlane.execTimeoutEvidence.clear();
                b.managementPlane.execTimeoutEvidence.add(evidence);
                if ("0".equals(mIdle.group(1))) {
                    b.evidenceLines.add(evidence);
                }
            }

            // Source route — JUNOS: system internet-options no-source-route
            if (ll.contains("no-source-route")) {
                b.managementPlane.sourceRouteEnabled = false;
                b.managementPlane.sourceRouteEvidence.clear();
                b.managementPlane.sourceRouteEvidence.add(evidence);
            } else if (ll.contains("source-route") && !isDelete) {
                b.managementPlane.sourceRouteEnabled = true;
                b.managementPlane.sourceRouteEvidence.clear();
                b.managementPlane.sourceRouteEvidence.add(evidence);
            }

            // Login / users
            Matcher mUser = Pattern.compile("(?i)set\\s+system\\s+login\\s+user\\s+(\\S+)\\s+.*").matcher(line);
            if (mUser.find() && !isDelete) {
                String name = mUser.group(1);
                String authType = "unknown";
                if (ll.contains("plain-text-password")) authType = "plain-text-password";
                else if (ll.contains("encrypted-password") || ll.contains("authentication plain-text-password")) authType = "encrypted-password";
                String priv = null;
                Matcher mClass = Pattern.compile("(?i)class\\s+(\\S+)").matcher(line);
                if (mClass.find()) priv = mClass.group(1);
                SecurityBaseline.Authentication.User u = new SecurityBaseline.Authentication.User();
                u.name = name;
                u.authType = authType;
                u.privilege = priv != null ? priv : "";
                u.evidence.add(evidence);
                b.authentication.users.add(u);
                if (authType.equals("plain-text-password")) b.evidenceLines.add(evidence);
            }

            // SNMP
            Matcher mSnmp = Pattern.compile("(?i)set\\s+snmp\\s+community\\s+(\\S+)\\s+.*").matcher(line);
            if (mSnmp.find() && !isDelete) {
                String comm = mSnmp.group(1);
                SecurityBaseline.Snmp.Community c = new SecurityBaseline.Snmp.Community();
                c.name = comm;
                if ("public".equalsIgnoreCase(comm)) c.classification = "default-public";
                else if ("private".equalsIgnoreCase(comm)) c.classification = "default-private";
                else c.classification = "custom";
                c.evidence.add(evidence);
                b.snmp.communities.add(c);
                if (c.classification.startsWith("default-")) b.evidenceLines.add(evidence);
            }

            // Syslog
            if (ll.contains("set system syslog") && !isDelete) {
                b.logging.enabled = true;
                Matcher mSysHost = Pattern.compile("set\\s+system\\s+syslog\\s+host\\s+(\\S+)", Pattern.CASE_INSENSITIVE).matcher(line);
                if (mSysHost.find()) b.logging.hosts.add(mSysHost.group(1));
                b.logging.evidence.add(evidence);
                b.evidenceLines.add(evidence);
            }
        }

        return b;
    }
}

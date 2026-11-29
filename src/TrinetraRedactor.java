import java.util.*;
import java.util.regex.*;

/**
 * Removes credential-like values before text leaves this machine (LLM prompts)
 * or is copied into a generated report. Deliberately greedy on configuration
 * lines: everything after a secret-bearing keyword is dropped. Pattern-based,
 * so unusual secret syntax can still slip through.
 * Mirrors redact_lines() in bridge/lab_api.py.
 */
public final class TrinetraRedactor {
    private TrinetraRedactor() {}

    private static final Pattern KEYWORD = Pattern.compile(
        "(?i)((?<![A-Za-z])(?:password|passwd|secret|psksecret|phash|community|passphrase|"
        + "pre-shared-key|preshared-key|key-string|auth-password|auth-pwd|priv-pwd|pwd|priv-password|private-key|"
        + "secretaccesskey|secret[_-]access[_-]key|access[_-]?key(?:[_-]?id)?|api[_-]?key|"
        + "token|key|md5|sha)(?![A-Za-z-])\"?(?:\\s*[:=]\\s*|\\s+))(\\S.*)$");
    private static final Pattern HASH = Pattern.compile("\\$(?:1|5|6|8|9|y|2[aby])\\$\\S+");
    private static final Pattern AWS_KEY = Pattern.compile("\\b(?:AKIA|ASIA)[0-9A-Z]{16}\\b");
    private static final Pattern API_KEY = Pattern.compile("\\b(?:AIza[0-9A-Za-z_-]{35}|sk-[0-9A-Za-z_-]{20,})");
    private static final Pattern URL_CREDENTIAL = Pattern.compile("(?i)(\\b[a-z][a-z0-9+.-]*://)[^/\\s:@]+:[^/\\s@]+@");
    private static final Pattern PEM = Pattern.compile(
        "(?s)-----BEGIN [A-Z ]*KEY-----.*?(?:-----END [A-Z ]*KEY-----|\\z)");

    /** Shapes that are secrets wherever they appear; safe to apply to prose. */
    public static String scrub(String text) {
        if (text == null) return "";
        String safe = PEM.matcher(text).replaceAll("[REDACTED KEY MATERIAL]");
        safe = HASH.matcher(safe).replaceAll("[REDACTED]");
        safe = AWS_KEY.matcher(safe).replaceAll("[REDACTED]");
        safe = API_KEY.matcher(safe).replaceAll("[REDACTED]");
        return URL_CREDENTIAL.matcher(safe).replaceAll("$1[REDACTED]@");
    }

    /** Full redaction for configuration text, processed line by line. */
    public static String config(String text) {
        if (text == null) return "";
        List<String> out = new ArrayList<>();
        boolean snmpBlock = false;
        for (String line : scrub(text).split("\\r?\\n", -1)) {
            String t = line.trim().toLowerCase(Locale.ROOT);
            if (t.startsWith("config ")) snmpBlock = t.contains("snmp community");
            else if (t.equals("end")) snmpBlock = false;
            String safe = line;
            if (snmpBlock) safe = safe.replaceAll("(?i)^(\\s*set\\s+name\\s+)\\S.*$", "$1[REDACTED]");
            out.add(KEYWORD.matcher(safe).replaceAll("$1[REDACTED]"));
        }
        return String.join("\n", out);
    }
}

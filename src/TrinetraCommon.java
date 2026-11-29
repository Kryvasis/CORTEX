import java.io.*;
import java.nio.file.*;
import java.time.*;
import java.time.format.*;
import java.util.*;
import java.util.concurrent.*;

/**
 * Shared utilities for Trinetra beta.
 * File IO, timestamps, shell execution, atomic writes, logging.
 */
public class TrinetraCommon {

    public static final String PROJECT_ROOT = System.getProperty("trinetra.root", resolveProjectRoot());
    public static final Path SESSIONS_DIR = Path.of(PROJECT_ROOT, "sessions");
    public static final Path STAT_SCRIPTS_DIR = Path.of(PROJECT_ROOT, "stat_scripts");
    public static final Path OUTPUT_DIR = Path.of(PROJECT_ROOT, "output");
    public static final Path GLOBAL_BRAIN_STATE = Path.of(PROJECT_ROOT, "brain_state.json");
    /** Neutral per-user config dir for LLM provider keys. */
    public static final Path TRI_CONFIG_DIR = Path.of(System.getProperty("user.home"), ".trinetra");
    /**
     * Optional project-root configuration file (gitignored; carries local
     * API keys).  Checked before environment variables and per-user key
     * files so a checkout-local config always wins.
     */
    public static final Path CONFIG_JSON = Path.of(PROJECT_ROOT, "config.json");

    public static final String BRAIN_COMPRESS_BYTE_THRESHOLD_KEY = "trinetra.brain.compress.bytes";
    public static final long BRAIN_COMPRESS_BYTE_DEFAULT = 50000;
    public static final String BRAIN_COMPRESS_TOKEN_THRESHOLD_KEY = "trinetra.brain.compress.tokens";
    public static final long BRAIN_COMPRESS_TOKEN_DEFAULT = 12000;

    static {
        try {
            Files.createDirectories(SESSIONS_DIR);
            Files.createDirectories(OUTPUT_DIR);
        } catch (IOException e) {
            System.err.println("[trinetra] Failed to create base directories: " + e.getMessage());
        }
    }

    private static String resolveProjectRoot() {
        String prop = System.getProperty("trinetra.root");
        if (prop != null) return prop;
        try {
            Path cwd = Path.of(System.getProperty("user.dir")).toAbsolutePath();
            if (cwd.endsWith("Trinetra_v") || cwd.endsWith("Trinetra")) return cwd.toString();
            return cwd.toString();
        } catch (Exception e) {
            return System.getProperty("user.dir");
        }
    }

    public static String nowIso() {
        return Instant.now().atZone(ZoneOffset.UTC).format(DateTimeFormatter.ISO_INSTANT);
    }

    public static String sanitizeName(String name) {
        return name.replaceAll("[^a-zA-Z0-9_\\-]", "_");
    }

    public static Path sessionDir(String session) {
        return SESSIONS_DIR.resolve(sanitizeName(session));
    }

    public static Path sessionJson(String session) {
        return sessionDir(session).resolve(sanitizeName(session) + ".json");
    }

    public static Path sessionBrainMd(String session) {
        return sessionDir(session).resolve("brain_" + sanitizeName(session) + ".md");
    }

    public static Path sessionBrainBackup(String session) {
        return sessionDir(session).resolve("brain_" + sanitizeName(session) + ".bak.md");
    }

    public static Path sessionBrainState(String session) {
        return sessionDir(session).resolve("brain_state_" + sanitizeName(session) + ".json");
    }

    public static Path sessionArtifactsDir(String session) {
        return sessionDir(session).resolve("artifacts");
    }

    public static String readFile(Path path) {
        try {
            return Files.exists(path) ? Files.readString(path) : null;
        } catch (IOException e) {
            log("ERROR", "Failed to read " + path + ": " + e.getMessage());
            return null;
        }
    }

    public static void writeFile(Path path, String content) {
        try {
            Files.createDirectories(path.getParent());
            Files.writeString(path, content);
        } catch (IOException e) {
            log("ERROR", "Failed to write " + path + ": " + e.getMessage());
        }
    }

    public static void atomicWriteFile(Path path, String content) {
        try {
            Files.createDirectories(path.getParent());
            Path tmp = path.resolveSibling(path.getFileName() + ".tmp");
            Files.writeString(tmp, content);
            Files.move(tmp, path, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException e) {
            try {
                Path tmp = path.resolveSibling(path.getFileName() + ".tmp");
                Files.writeString(tmp, content);
                Files.move(tmp, path, StandardCopyOption.REPLACE_EXISTING);
            } catch (IOException ex) {
                log("ERROR", "Atomic write failed for " + path + ": " + ex.getMessage());
            }
        } catch (IOException e) {
            log("ERROR", "Write failed for " + path + ": " + e.getMessage());
        }
    }

    public static String readFileIfExists(Path path) {
        try {
            return Files.exists(path) ? Files.readString(path) : null;
        } catch (IOException e) {
            return null;
        }
    }

    public static void appendToFile(Path path, String content) {
        try {
            Files.createDirectories(path.getParent());
            Files.writeString(path, content, StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        } catch (IOException e) {
            log("ERROR", "Failed to append to " + path + ": " + e.getMessage());
        }
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> readJsonFile(Path path) {
        String content = readFile(path);
        if (content == null || content.isBlank()) return new LinkedHashMap<>();
        try {
            Object parsed = TrinetraJson.parse(content);
            if (parsed instanceof Map) return (Map<String, Object>) parsed;
        } catch (Exception e) {
            log("ERROR", "Failed to parse JSON from " + path + ": " + e.getMessage());
        }
        return new LinkedHashMap<>();
    }

    public static void writeJsonFile(Path path, Object data) {
        atomicWriteFile(path, TrinetraJson.prettyJson(data));
    }

    public static String[] execCommand(String... command) {
        return execCommand(30, command);
    }

    public static String[] execCommand(int timeoutSeconds, String... command) {
        return execCommand(timeoutSeconds, null, command);
    }

    public static String[] execCommand(int timeoutSeconds, Map<String, String> extraEnv,
                                       String... command) {
        Process proc = null;
        try {
            ProcessBuilder pb = new ProcessBuilder(command);
            pb.redirectErrorStream(false);
            pb.environment().put("LC_ALL", "C");
            if (extraEnv != null) pb.environment().putAll(extraEnv);
            proc = pb.start();
            final Process finalProc = proc;

            StringBuilder stdout = new StringBuilder();
            StringBuilder stderr = new StringBuilder();

            Thread outThread = new Thread(() -> {
                try (BufferedReader br = new BufferedReader(new InputStreamReader(finalProc.getInputStream()))) {
                    String line;
                    while ((line = br.readLine()) != null) stdout.append(line).append("\n");
                } catch (IOException ignored) {}
            });
            Thread errThread = new Thread(() -> {
                try (BufferedReader br = new BufferedReader(new InputStreamReader(finalProc.getErrorStream()))) {
                    String line;
                    while ((line = br.readLine()) != null) stderr.append(line).append("\n");
                } catch (IOException ignored) {}
            });

            outThread.start();
            errThread.start();

            boolean finished = proc.waitFor(timeoutSeconds, TimeUnit.SECONDS);
            if (!finished) {
                proc.destroyForcibly();
                return new String[]{ "", "Command timed out after " + timeoutSeconds + "s", "-1" };
            }

            outThread.join(2000);
            errThread.join(2000);

            return new String[]{
                stdout.toString().strip(),
                stderr.toString().strip(),
                String.valueOf(proc.exitValue())
            };
        } catch (Exception e) {
            return new String[]{ "", e.getMessage(), "-1" };
        } finally {
            if (proc != null && proc.isAlive()) {
                proc.destroyForcibly();
            }
        }
    }

    /** Advisory LLM text for a prompt, or null. See {@link TrinetraLlm}. */
    public static String execGemini(String prompt) {
        return TrinetraLlm.generate(prompt, readGeminiApiKey(), readFallbackKey());
    }

    /**
     * Read a top-level string value from the project-root config.json.
     * Returns null when the file or value is missing/blank/null-valued.
     */
    static String configJsonValue(String key) {
        Map<String, Object> cfg = readJsonFile(CONFIG_JSON);
        if (cfg.isEmpty()) return null;
        Object v = cfg.get(key);
        if (v == null) return null;
        String s = String.valueOf(v).strip();
        return (s.isEmpty() || "null".equalsIgnoreCase(s)) ? null : s;
    }

    private static String readFallbackKey() {
        // Project-root config.json first, then ~/.trinetra/ files.
        String cfgKey = configJsonValue("openrouter_api_key");
        if (cfgKey != null) return cfgKey;

        Path hexKeyFile = TRI_CONFIG_DIR.resolve("openrouter_api_key");
        if (Files.exists(hexKeyFile)) {
            try {
                String key = Files.readString(hexKeyFile).strip();
                if (!key.isEmpty()) return key;
            } catch (IOException ignored) {}
        }
        // Check fallback key
        Path keyFile = TRI_CONFIG_DIR.resolve("fallback_key");
        if (Files.exists(keyFile)) {
            try { return Files.readString(keyFile).strip(); } catch (IOException ignored) {}
        }
        // Check .env
        Path envFile = TRI_CONFIG_DIR.resolve(".env");
        if (Files.exists(envFile)) {
            try {
                for (String line : Files.readAllLines(envFile)) {
                    if (line.startsWith("OPENROUTER_API_KEY=")) {
                        return line.substring("OPENROUTER_API_KEY=".length()).strip().replace("\"", "");
                    }
                }
            } catch (IOException ignored) {}
        }
        return null;
    }

    /**
     * Gemini API key resolution order:
     * 1. project-root config.json ("gemini_api_key")
     * 2. GEMINI_API_KEY environment variable
     * 3. ~/.gemini/settings.json ("apiKey")
     */
    public static String readGeminiApiKey() {
        // Project-root config.json first (explicit, checkout-local config).
        String cfgKey = configJsonValue("gemini_api_key");
        if (cfgKey != null) return cfgKey;

        // Check environment variable second
        String envKey = System.getenv("GEMINI_API_KEY");
        if (envKey != null && !envKey.strip().isEmpty()) return envKey.strip();

        // Check ~/.gemini/settings.json
        Path settingsFile = Path.of(System.getProperty("user.home"), ".gemini", "settings.json");
        if (Files.exists(settingsFile)) {
            try {
                String content = Files.readString(settingsFile);
                // Simple parse: look for "apiKey": "..."
                int idx = content.indexOf("\"apiKey\"");
                if (idx >= 0) {
                    int colonIdx = content.indexOf(':', idx);
                    int quoteStart = content.indexOf('"', colonIdx + 1);
                    int quoteEnd = content.indexOf('"', quoteStart + 1);
                    if (quoteStart >= 0 && quoteEnd >= 0) {
                        return content.substring(quoteStart + 1, quoteEnd).strip();
                    }
                }
            } catch (IOException ignored) {}
        }

        return null;
    }

    public static void log(String level, String msg) {
        String ts = nowIso();
        System.err.println("[" + ts + "] [" + level + "] " + msg);
    }

    public static void logInfo(String msg) { log("INFO", msg); }
    public static void logError(String msg) { log("ERROR", msg); }
    public static void logWarn(String msg) { log("WARN", msg); }

    /** Append to session-specific log file at sessions/<name>/run.log */
    public static void sessionLog(String sessionName, String vCode, String msg) {
        try {
            Path logDir = SESSIONS_DIR.resolve(sanitizeName(sessionName));
            Files.createDirectories(logDir);
            Path logFile = logDir.resolve("run.log");
            String line = "[" + nowIso() + "] [" + vCode + "] " + msg + "\n";
            Files.writeString(logFile, line, StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        } catch (IOException ignored) {}
    }

    public static long estimateTokens(String text) {
        if (text == null) return 0;
        return Math.max(1, text.length() / 4);
    }

    public static String extractSummaryFromAiResponse(String response) {
        if (response == null) return null;
        String cleaned = response.trim();
        // Strip markdown code fences if present
        if (cleaned.startsWith("```")) {
            int firstNewline = cleaned.indexOf('\n');
            if (firstNewline > 0) cleaned = cleaned.substring(firstNewline + 1);
            if (cleaned.endsWith("```")) cleaned = cleaned.substring(0, cleaned.length() - 3);
        }
        return cleaned.strip();
    }

    // ── JSON helper methods ──

    public static String getString(Object val, String key, String def) {
        if (val instanceof Map) {
            Object v = ((Map<?, ?>) val).get(key);
            return v != null ? v.toString() : def;
        }
        return def;
    }

    public static int getInt(Object val, String key, int def) {
        if (val instanceof Map) {
            Object v = ((Map<?, ?>) val).get(key);
            if (v instanceof Number) return ((Number) v).intValue();
            if (v instanceof String) {
                try { return Integer.parseInt((String) v); } catch (Exception e) { return def; }
            }
        }
        return def;
    }

    @SuppressWarnings("unchecked")
    public static List<Map<String, Object>> getList(Object val, String key) {
        if (val instanceof Map) {
            Object v = ((Map<?, ?>) val).get(key);
            if (v instanceof List) {
                List<Object> raw = (List<Object>) v;
                List<Map<String, Object>> result = new ArrayList<>();
                for (Object item : raw) {
                    if (item instanceof Map) result.add((Map<String, Object>) item);
                }
                return result;
            }
        }
        return new ArrayList<>();
    }

    @SuppressWarnings("unchecked")
    public static List<String> getStringList(Object val, String key) {
        if (val instanceof Map) {
            Object v = ((Map<?, ?>) val).get(key);
            if (v instanceof List) {
                List<String> result = new ArrayList<>();
                for (Object item : (List<Object>) v) {
                    result.add(item != null ? item.toString() : "");
                }
                return result;
            }
        }
        return new ArrayList<>();
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> getMap(Object val, String key) {
        if (val instanceof Map) {
            Object v = ((Map<?, ?>) val).get(key);
            if (v instanceof Map) return (Map<String, Object>) v;
        }
        return new LinkedHashMap<>();
    }

    public static Map<String, Object> newMap() { return new LinkedHashMap<>(); }

    @SafeVarargs
    public static Map<String, Object> mapOf(String... keysAndValues) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i + 1 < keysAndValues.length; i += 2) {
            m.put(keysAndValues[i], keysAndValues[i + 1]);
        }
        return m;
    }

    public static List<Object> newList() { return new ArrayList<>(); }
}

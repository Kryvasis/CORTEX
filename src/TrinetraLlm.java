import java.net.URI;
import java.net.http.*;
import java.time.Duration;
import java.util.*;

/**
 * Direct HTTPS client for the advisory LLM. No CLI, no shell, no tools: the
 * model can only return text. Keys travel in request headers, never in process
 * arguments. Set TRINETRA_LLM=off to disable all outbound LLM calls.
 */
public final class TrinetraLlm {
    private TrinetraLlm() {}

    static final String GEMINI_MODEL = "gemini-3.1-flash-lite";
    static final String OPENROUTER_MODEL = "nvidia/nemotron-3-ultra-550b-a55b:free";
    private static final String GEMINI_URL =
        "https://generativelanguage.googleapis.com/v1beta/models/" + GEMINI_MODEL + ":generateContent";
    private static final String OPENROUTER_URL = "https://openrouter.ai/api/v1/chat/completions";
    private static final Duration TIMEOUT = Duration.ofSeconds(40);
    private static final int MAX_OUTPUT_TOKENS = 8192;
    /** One process (one report) stops starting new requests after this long. */
    private static final long BUDGET_NANOS = Duration.ofSeconds(70).toNanos();
    private static long firstCall;

    static boolean disabled() {
        return "off".equalsIgnoreCase(String.valueOf(System.getenv("TRINETRA_LLM")).trim());
    }

    /** Gemini first, OpenRouter second. Returns null when neither yields text. */
    static String generate(String prompt, String geminiKey, String openRouterKey) {
        if (disabled() || prompt == null || prompt.isBlank()) return null;
        synchronized (TrinetraLlm.class) {
            if (firstCall == 0) firstCall = System.nanoTime();
            else if (System.nanoTime() - firstCall > BUDGET_NANOS) {
                TrinetraCommon.logWarn("LLM time budget used up; continuing without further LLM text");
                return null;
            }
        }
        // Last line of defence; callers redact configuration text themselves.
        String safe = TrinetraRedactor.scrub(prompt);
        if (geminiKey != null) {
            String text = gemini(safe, geminiKey);
            if (text != null) return text;
        }
        if (openRouterKey != null) return openRouter(safe, openRouterKey);
        if (geminiKey == null) TrinetraCommon.logWarn("No API key available for LLM query");
        return null;
    }

    private static String gemini(String prompt, String key) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("contents", List.of(Map.of("parts", List.of(Map.of("text", prompt)))));
        Map<String, Object> config = new LinkedHashMap<>();
        config.put("temperature", 0.2);
        config.put("maxOutputTokens", MAX_OUTPUT_TOKENS);
        body.put("generationConfig", config);
        Map<String, Object> reply = post("Gemini", GEMINI_URL, "x-goog-api-key", key, body);
        if (reply == null) return null;
        List<Map<String, Object>> candidates = TrinetraJson.getList(reply, "candidates");
        if (candidates.isEmpty()) return null;
        StringBuilder text = new StringBuilder();
        for (Map<String, Object> part : TrinetraJson.getList(
                TrinetraJson.getMap(candidates.get(0), "content"), "parts")) {
            if (Boolean.TRUE.equals(part.get("thought"))) continue;
            text.append(TrinetraJson.getString(part, "text", ""));
        }
        return text.toString().isBlank() ? null : text.toString().strip();
    }

    private static String openRouter(String prompt, String key) {
        Map<String, Object> message = new LinkedHashMap<>();
        message.put("role", "user");
        message.put("content", prompt);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("model", OPENROUTER_MODEL);
        body.put("messages", List.of(message));
        body.put("max_tokens", MAX_OUTPUT_TOKENS);
        Map<String, Object> reply = post("OpenRouter", OPENROUTER_URL, "Authorization", "Bearer " + key, body);
        if (reply == null) return null;
        List<Map<String, Object>> choices = TrinetraJson.getList(reply, "choices");
        if (choices.isEmpty()) return null;
        String text = TrinetraJson.getString(TrinetraJson.getMap(choices.get(0), "message"), "content", null);
        return text == null || text.isBlank() ? null : text.strip();
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> post(String provider, String url, String header, String value,
                                            Map<String, Object> body) {
        try {
            HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();
            HttpRequest request = HttpRequest.newBuilder(URI.create(url)).timeout(TIMEOUT)
                .header("Content-Type", "application/json").header(header, value)
                .POST(HttpRequest.BodyPublishers.ofString(TrinetraJson.toJson(body))).build();
            HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() != 200) {
                TrinetraCommon.logWarn(provider + " returned HTTP " + response.statusCode());
                return null;
            }
            Object parsed = TrinetraJson.parse(response.body());
            return parsed instanceof Map ? (Map<String, Object>) parsed : null;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
        } catch (Exception e) {
            TrinetraCommon.logWarn(provider + " request failed: " + e.getClass().getSimpleName());
            return null;
        }
    }
}

package io.github.begdebekir.burp.common;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.Http;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;

import java.util.Set;

/** Safe request sending and request-shaping helpers. */
public final class Net {
    private static final Set<String> STATIC_EXT = Set.of(
            "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "bmp", "css", "woff", "woff2", "ttf", "eot", "otf",
            "mp4", "mp3", "webm", "avi", "mov", "pdf", "zip", "gz", "map");

    private Net() {}

    /** Max retries on 429 / 503 rate limiting (0 disables). */
    public static volatile int rateLimitRetries = 3;
    /** Upper bound for one back-off wait, in milliseconds (Retry-After is capped to this). */
    public static volatile long maxBackoffMillis = 10_000;

    /** Where failed requests are reported; set by {@link #logTo} (every extension does so via {@link Workers#pool}). */
    private static volatile burp.api.montoya.logging.Logging log;

    /** Report request failures to this extension's Errors tab instead of only returning null. */
    public static void logTo(MontoyaApi api) {
        try {
            log = api.logging();
        } catch (RuntimeException e) {
            log = null;
        }
    }

    private static void failed(HttpRequest req, Exception e) {
        burp.api.montoya.logging.Logging l = log;
        if (l == null) return;
        String url;
        try {
            url = req.url();
        } catch (RuntimeException ex) {
            url = "(unknown URL)";
        }
        l.logToError("Request failed: " + req.method() + " " + url + " — " + e);
    }

    /**
     * Sends the request; returns null on network failure or missing response.
     * Rate limiting (429, or 503 with Retry-After) is retried with back-off so long scans do not fill up with
     * throttled responses; one transient network failure is retried once.
     */
    public static HttpRequestResponse send(Http http, HttpRequest req) {
        HttpRequestResponse last = null;
        boolean netRetried = false;
        for (int attempt = 0; ; attempt++) {
            HttpRequestResponse rr;
            try {
                rr = http.sendRequest(req);
            } catch (Exception e) {
                failed(req, e);
                rr = null;
            }
            if (!ok(rr)) {
                if (netRetried || Thread.currentThread().isInterrupted()) return last;
                netRetried = true;
                if (!sleep(300)) return last;
                continue;
            }
            last = rr;
            long wait = backoff(rr.response().statusCode(), rr.response().headerValue("Retry-After"), attempt);
            if (wait < 0 || attempt >= rateLimitRetries) return rr;
            if (!sleep(wait)) return rr;
        }
    }

    /** Sends exactly once: no rate-limit or network retries (for timing-sensitive tools such as race testing). */
    public static HttpRequestResponse sendOnce(Http http, HttpRequest req) {
        try {
            HttpRequestResponse rr = http.sendRequest(req);
            return ok(rr) ? rr : null;
        } catch (Exception e) {
            failed(req, e);
            return null;
        }
    }

    /** Milliseconds to wait before retrying, or -1 when the response is not rate limiting. */
    public static long backoff(int status, String retryAfter, int attempt) {
        boolean limited = status == 429 || (status == 503 && retryAfter != null && !retryAfter.isBlank());
        if (!limited) return -1;
        long ms = 1000L << Math.min(attempt, 4);
        if (retryAfter != null) {
            try {
                ms = Long.parseLong(retryAfter.trim()) * 1000L;
            } catch (NumberFormatException ignored) {
                // HTTP-date form: keep exponential back-off
            }
        }
        return Math.max(100, Math.min(ms, maxBackoffMillis));
    }

    private static boolean sleep(long ms) {
        try {
            Thread.sleep(ms);
            return true;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    public static HttpRequestResponse send(MontoyaApi api, HttpRequest req) {
        if (log == null) logTo(api);
        return send(api.http(), req);
    }

    public static boolean ok(HttpRequestResponse rr) {
        return rr != null && rr.response() != null;
    }

    public static int status(HttpRequestResponse rr) {
        return ok(rr) ? rr.response().statusCode() : -1;
    }

    public static String body(HttpRequestResponse rr) {
        return ok(rr) ? rr.response().bodyToString() : "";
    }

    public static int length(HttpRequestResponse rr) {
        return ok(rr) ? rr.response().body().length() : -1;
    }

    /** Replace a header if present (case-insensitive), otherwise add it. */
    public static HttpRequest setHeader(HttpRequest req, String name, String value) {
        return req.hasHeader(name) ? req.withUpdatedHeader(name, value) : req.withAddedHeader(name, value);
    }

    /** Remove every header with that name (Burp removes one per call). */
    public static HttpRequest removeHeaderAll(HttpRequest req, String name) {
        HttpRequest r = req;
        int guard = 0;
        while (r.hasHeader(name) && guard++ < 20) r = r.withRemovedHeader(name);
        return r;
    }

    /** Append a query parameter to the raw path without touching existing ones. */
    public static HttpRequest addQuery(HttpRequest req, String name, String value) {
        String path = req.path();
        String sep = path.contains("?") ? "&" : "?";
        return req.withPath(path + sep + name + "=" + value);
    }

    /**
     * Replace bytes [start, end) of the raw request, fixing Content-Length when the
     * change is in the body. Works on bytes, so non-ASCII content is preserved.
     */
    public static HttpRequest splice(HttpRequest req, int start, int end, String replacement) {
        byte[] raw = req.toByteArray().getBytes();
        byte[] rep = replacement.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        byte[] out = new byte[raw.length - (end - start) + rep.length];
        System.arraycopy(raw, 0, out, 0, start);
        System.arraycopy(rep, 0, out, start, rep.length);
        System.arraycopy(raw, end, out, start + rep.length, raw.length - end);
        HttpRequest r = HttpRequest.httpRequest(req.httpService(), burp.api.montoya.core.ByteArray.byteArray(out));
        if (start >= req.bodyOffset() || r.hasHeader("Content-Length")) r = r.withBody(r.body());
        return r;
    }

    /** Encode a raw payload so it survives the parameter's syntax (URL, JSON, XML…). */
    public static String encodeFor(burp.api.montoya.http.message.params.HttpParameterType type, String v) {
        return switch (type) {
            case URL, BODY, COOKIE -> java.net.URLEncoder.encode(v, java.nio.charset.StandardCharsets.UTF_8).replace("+", "%20");
            case JSON -> MiniJson.quote(v).substring(1, MiniJson.quote(v).length() - 1);
            case XML, XML_ATTRIBUTE -> v.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
            default -> v;
        };
    }

    /** Replace one parsed parameter's value with a raw payload (encoded for its type). */
    public static HttpRequest withParamValue(HttpRequest req, burp.api.montoya.http.message.params.ParsedHttpParameter p, String payload) {
        var r = p.valueOffsets();
        String enc = encodeFor(p.type(), payload);
        if (p.type() == burp.api.montoya.http.message.params.HttpParameterType.JSON) {
            byte[] raw = req.toByteArray().getBytes();
            boolean quoted = r.startIndexInclusive() > 0 && raw[r.startIndexInclusive() - 1] == '"';
            if (!quoted) enc = "\"" + enc + "\"";
        }
        return splice(req, r.startIndexInclusive(), r.endIndexExclusive(), enc);
    }

    /** Parameters worth injecting into (URL, body, JSON, XML, multipart, cookies optional). */
    public static java.util.List<burp.api.montoya.http.message.params.ParsedHttpParameter> injectable(HttpRequest req, boolean cookies) {
        java.util.List<burp.api.montoya.http.message.params.ParsedHttpParameter> out = new java.util.ArrayList<>();
        for (var p : req.parameters()) {
            switch (p.type()) {
                case COOKIE -> { if (cookies) out.add(p); }
                default -> out.add(p);
            }
        }
        return out;
    }

    public static boolean isStatic(HttpRequest req) {
        String ext = req.fileExtension();
        return ext != null && STATIC_EXT.contains(ext.toLowerCase());
    }

    public static String hostOf(HttpRequest req) {
        return req.httpService().host().toLowerCase();
    }

    /** scheme://host[:port] for the request's service. */
    public static String origin(HttpRequest req) {
        var svc = req.httpService();
        boolean def = (svc.secure() && svc.port() == 443) || (!svc.secure() && svc.port() == 80);
        return (svc.secure() ? "https://" : "http://") + svc.host() + (def ? "" : ":" + svc.port());
    }
}

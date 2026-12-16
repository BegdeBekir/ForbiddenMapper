package io.github.begdebekir.burp.forbiddenmapper;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/** Pure path helpers: normalisation, joining, word-list parsing, alternate routes and "expected public" rules. */
public final class Paths {
    private Paths() {}

    private static final Set<String> STATIC_EXT = Set.of(
            "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "bmp", "css", "js", "mjs", "map", "woff", "woff2", "ttf",
            "eot", "otf", "mp4", "mp3", "webm");
    /** Last segments that are public by design even inside a protected area. */
    private static final Set<String> PUBLIC_BY_DESIGN = Set.of(
            "login", "logout", "signin", "sign-in", "signout", "sign-out", "signup", "sign-up", "register", "forgot",
            "forgot-password", "reset-password", "logon", "health", "healthz", "ping", "robots.txt", "favicon.ico");
    private static final Pattern PASSWORD_FIELD = Pattern.compile("type\\s*=\\s*[\"']?password", Pattern.CASE_INSENSITIVE);
    private static final Pattern LOGIN_LOCATION = Pattern.compile(
            "(?i)(log-?in|sign-?in|logon|/auth|/sso|/oauth|/session/new|/cas/|returnurl=|redirect_uri=|next=)");

    /** Path without query/fragment and without trailing slashes ("/" stays "/"). */
    public static String normalize(String path) {
        if (path == null || path.isEmpty()) return "/";
        int q = path.indexOf('?');
        if (q >= 0) path = path.substring(0, q);
        int h = path.indexOf('#');
        if (h >= 0) path = path.substring(0, h);
        if (!path.startsWith("/")) path = "/" + path;
        while (path.length() > 1 && path.endsWith("/")) path = path.substring(0, path.length() - 1);
        return path;
    }

    /** dir + "/" + word, without doubled slashes. */
    public static String join(String dir, String word) {
        String d = normalize(dir);
        String w = word;
        while (w.startsWith("/")) w = w.substring(1);
        return d.equals("/") ? "/" + w : d + "/" + w;
    }

    /** The parent directory of a path ("/a/b" -> "/a", "/a" -> "/"). */
    public static String parent(String path) {
        String p = normalize(path);
        int i = p.lastIndexOf('/');
        return i <= 0 ? "/" : p.substring(0, i);
    }

    /** The last segment of a path ("" for "/"). */
    public static String name(String path) {
        if (path == null) return "";
        String p = normalize(path);
        return p.substring(p.lastIndexOf('/') + 1);
    }

    /** Path segments, without empty ones. */
    public static List<String> segments(String path) {
        List<String> out = new ArrayList<>();
        for (String s : normalize(path).split("/")) if (!s.isEmpty()) out.add(s);
        return out;
    }

    /** True when {@code child} lies strictly under {@code dir}. */
    public static boolean isUnder(String child, String dir) {
        String d = normalize(dir), c = normalize(child);
        if (d.equals("/")) return !c.equals("/");
        return c.startsWith(d + "/");
    }

    /**
     * Parses a word list: one word per line, blank lines and {@code #} comments ignored, a leading slash removed.
     * Words with whitespace, a scheme, a query, a {@code ;} path parameter, percent-encoding, or {@code ..} / {@code .}
     * segments are skipped: ForbiddenMapper maps content, it never sends path-normalisation or encoding tricks. Order is kept, duplicates removed.
     */
    public static List<String> parseWords(String text) {
        Set<String> out = new LinkedHashSet<>();
        if (text == null) return new ArrayList<>();
        for (String line : text.split("\\r?\\n")) {
            String w = trimWord(line);
            if (w == null || rejectReason(w) != null) continue;
            out.add(w);
        }
        return new ArrayList<>(out);
    }

    /**
     * The lines of a word list that {@link #parseWords} skips, each as {@code "word (reason)"}, so the settings can
     * show them instead of dropping them silently. Blank lines and comments are not reported.
     */
    public static List<String> rejectedWords(String text) {
        List<String> out = new ArrayList<>();
        if (text == null) return out;
        for (String line : text.split("\\r?\\n")) {
            String w = trimWord(line);
            if (w == null) continue;
            String why = rejectReason(w);
            if (why != null) out.add(line.trim() + " (" + why + ")");
        }
        return out;
    }

    /** The word without surrounding blanks and slashes, or null for a blank line or a comment. */
    private static String trimWord(String line) {
        String w = line.trim();
        if (w.isEmpty() || w.startsWith("#")) return null;
        while (w.startsWith("/")) w = w.substring(1);
        while (w.endsWith("/")) w = w.substring(0, w.length() - 1);
        return w;
    }

    /** Why a word is not mapped, or null when it is a plain path. */
    private static String rejectReason(String w) {
        if (w.isEmpty()) return "empty path";
        if (w.contains("://")) return "a URL, not a path";
        if (w.contains("?") || w.contains("#")) return "query or fragment";
        if (w.contains(";")) return "path parameter";
        if (w.contains("%")) return "encoded characters";
        if (w.chars().anyMatch(Character::isWhitespace)) return "whitespace";
        for (String seg : w.split("/")) {
            if (seg.isEmpty()) return "empty segment";
            if (seg.equals("..") || seg.equals(".")) return "dot segment";
        }
        return null;
    }

    /**
     * Alternate routes that commonly lead to the same resource as {@code child} (a path under the protected area
     * {@code base}): the API path under the UI path and the UI path under an API prefix. These are ordinary routes an
     * application exposes, not encodings: the question is whether access control is enforced on all of them.
     */
    public static List<String> alternates(String base, String child) {
        String b = normalize(base), c = normalize(child);
        Set<String> out = new LinkedHashSet<>();
        String rel = c.equals(b) ? "" : (isUnder(c, b) ? c.substring(b.equals("/") ? 1 : b.length() + 1) : null);
        if (rel == null) return new ArrayList<>();
        if (b.equals("/") || b.startsWith("/api/") || b.equals("/api")) return new ArrayList<>();
        if (rel.isEmpty()) {                                   // the protected base itself
            out.add("/api" + b);
            out.add("/api/v1" + b);
        } else if (rel.startsWith("api/")) {                   // an API route under the UI area
            String rest = rel.substring(4);
            if (!rest.isEmpty()) {
                out.add("/api" + b + "/" + rest);
                out.add("/api/" + rest);
            }
        } else if (!rel.equals("api") && !rel.matches("v\\d+(/.*)?")) {
            out.add(b + "/api/" + rel);
            out.add(b + "/api/v1/" + rel);
            out.add("/api" + b + "/" + rel);
            out.add("/api/v1" + b + "/" + rel);
            out.add("/api/" + rel);
        }
        out.remove(c);
        return new ArrayList<>(out);
    }

    /**
     * Why a 2xx answer under a protected area is expected (a login page, a static asset, a health probe), or null when
     * it is not and should be treated as an enforcement gap.
     */
    public static String expectedPublic(String path, String body) {
        String n = name(path).toLowerCase(Locale.ROOT);
        int dot = n.lastIndexOf('.');
        if (dot >= 0 && STATIC_EXT.contains(n.substring(dot + 1))) return "static file";
        if (PUBLIC_BY_DESIGN.contains(n)) return "public by design (" + n + ")";
        if (body != null && PASSWORD_FIELD.matcher(body).find()) return "login form";
        return null;
    }

    /** True when a redirect target looks like a login / SSO page. */
    public static boolean isLoginLocation(String location) {
        return location != null && LOGIN_LOCATION.matcher(location).find();
    }
}

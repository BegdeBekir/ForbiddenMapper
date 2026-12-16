package io.github.begdebekir.burp.forbiddenmapper;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentSkipListMap;

/**
 * Thread-safe model of the mapped areas: every path that exists (plus each mapping base), keyed by origin + path,
 * rendered as a tree in the UI. Kept independent of Swing so it can be tested offline.
 */
public final class AreaTree {
    public record Entry(String origin, String path, String kind, int status, boolean finding) {
        public String label() {
            return Paths.name(path).isEmpty() ? "/" : Paths.name(path);
        }

        public String annotation() {
            return "[" + kind + (status > 0 ? " " + status : "") + (finding ? " · UNPROTECTED" : "") + "]";
        }
    }

    /** Upper bound on the paths kept for the tree view (the table keeps every row); bounds memory on large projects. */
    public static final int MAX_ENTRIES = 20_000;

    private final Map<String, Entry> entries = new ConcurrentSkipListMap<>();

    /** Adds or updates a path. Returns false when the tree is full and the path was not added. */
    public boolean put(String origin, String path, String kind, int status, boolean finding) {
        String p = Paths.normalize(path);
        String key = origin + p;
        if (!entries.containsKey(key) && entries.size() >= MAX_ENTRIES) return false;
        entries.merge(key, new Entry(origin, p, kind, status, finding),
                (old, neu) -> neu.finding || !old.finding ? neu : old);
        return true;
    }

    public void clear() {
        entries.clear();
    }

    public List<Entry> entries() {
        return new ArrayList<>(entries.values());
    }

    public int size() {
        return entries.size();
    }

    /** One indented line per path, ordered as the tree shows them (used by the UI export and the tests). */
    public List<String> lines() {
        List<String> out = new ArrayList<>();
        String lastOrigin = null;
        for (Entry e : entries.values()) {
            if (!e.origin.equals(lastOrigin)) {
                out.add(e.origin);
                lastOrigin = e.origin;
            }
            int depth = Paths.segments(e.path).size();
            out.add("  ".repeat(Math.max(1, depth)) + e.path + " " + e.annotation());
        }
        return out;
    }
}

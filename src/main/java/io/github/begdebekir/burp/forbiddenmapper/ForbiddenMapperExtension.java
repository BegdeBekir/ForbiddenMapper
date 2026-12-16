package io.github.begdebekir.burp.forbiddenmapper;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.Http;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.scanner.scancheck.ActiveScanCheck;
import burp.api.montoya.scanner.scancheck.ScanCheckType;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import io.github.begdebekir.burp.common.Issues;
import io.github.begdebekir.burp.common.Net;
import io.github.begdebekir.burp.common.ResultsTable;
import io.github.begdebekir.burp.common.Text;
import io.github.begdebekir.burp.common.Ui;
import io.github.begdebekir.burp.common.Workers;

import javax.swing.*;
import javax.swing.tree.DefaultMutableTreeNode;
import javax.swing.tree.DefaultTreeCellRenderer;
import javax.swing.tree.DefaultTreeModel;
import java.awt.*;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Collections;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * ForbiddenMapper — content discovery behind a 401/403 and access-control consistency checking.
 *
 * <p>For a forbidden path (e.g. {@code /admin} → 403) it first learns how the application answers random,
 * definitely-absent siblings, so it can tell "exists but you may not see it" from "does not exist". It then requests
 * a word list of children under the forbidden area, classifies each with that oracle, shows the existing ones as a
 * tree, and reports a child that serves content while its parent is protected ("access control enforced on the parent
 * but not on a child"), plus the same gap on alternate routes to a protected child.</p>
 *
 * <p>ForbiddenMapper is not a 401/403 bypass tool: it never mutates the forbidden request (no path-normalisation
 * tricks, no encodings, no override headers, no method or protocol changes) and it never reports that the original
 * path became reachable. Every discovery request is an ordinary GET of an ordinary path with the user's own session;
 * the finding is a <em>different</em> path that the application serves while it protects its parent.</p>
 *
 * <p>The same engine ({@link Job}) runs from the context menu ("map the area behind this path", on demand, with the
 * full request budget and recursion depth) and, when the user opts in, as a bounded {@link ActiveScanCheck} on 401/403
 * GET responses that Burp's scanner audits (one level, its own small budget, each area mapped once per session).</p>
 */
public class ForbiddenMapperExtension implements BurpExtension {
    /** Shown in Burp's Extensions list and the BApp Store; the tab keeps the short name. */
    static final String NAME = "ForbiddenMapper \u2013 401/403 Access Control Mapper";
    static final String TAB = "ForbiddenMapper";
    static final String ISSUE_CHILD = "Access control enforced on the parent but not on a child (ForbiddenMapper)";
    static final String ISSUE_ALT = "Access control inconsistent across alternate routes (ForbiddenMapper)";
    static final int ABSENT_SAMPLES = 3;
    /** Response bodies longer than this are compared on their first part only (bounds memory and comparison time). */
    static final int MAX_BODY = 200_000;
    /** Areas the scan check already mapped this session (bounded, cleared on unload). */
    static final int MAX_SCANNED = 5_000;

    private MontoyaApi api;
    private ExecutorService pool;
    private volatile ResultsTable table;
    private final AreaTree areaTree = new AreaTree();
    private volatile JTree tree;
    private volatile DefaultTreeModel treeModel;
    private final AtomicBoolean treePending = new AtomicBoolean();
    private final AtomicBoolean treeFullLogged = new AtomicBoolean();
    /** Latest settings snapshot, refreshed on the EDT whenever a setting changes; read by the active scan check. */
    private volatile Settings current = Settings.defaults();
    private final Set<String> scanned = Collections.synchronizedSet(Collections.newSetFromMap(
            new LinkedHashMap<String, Boolean>(64, 0.75f, false) {
                private static final long serialVersionUID = 1L;

                @Override
                protected boolean removeEldestEntry(Map.Entry<String, Boolean> e) { return size() > MAX_SCANNED; }
            }));

    private final AtomicInteger rowNo = new AtomicInteger();
    private final AtomicInteger probes = new AtomicInteger();
    private final AtomicInteger existing = new AtomicInteger();
    private final AtomicInteger findings = new AtomicInteger();
    private final AtomicInteger failures = new AtomicInteger();
    private final AtomicInteger stopGen = new AtomicInteger();
    /** Why the last map ended early (budget, Stop), shown next to the counters; empty when it completed. */
    private volatile String lastNote = "";

    private JTextArea customWords;
    private JCheckBox builtin;
    private JCheckBox onlyExisting;
    private JCheckBox testAlternates;
    private JCheckBox reportIssues;
    private JCheckBox inScopeOnly;
    private JCheckBox scanEnabled;
    private JSpinner delayMs;
    private JSpinner maxRequests;
    private JSpinner scanMax;
    private JSpinner depth;
    private volatile JLabel stats;
    private JLabel problem;

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName(NAME);
        pool = Workers.pool(api, "forbiddenmapper", 2);
        SwingUtilities.invokeLater(() -> {
            JComponent ui = buildUi();
            Ui.themed(api, ui);
            api.userInterface().registerSuiteTab(TAB, ui);
        });
        api.userInterface().registerContextMenuItemsProvider(new Menu());
        api.scanner().registerActiveScanCheck(new Active(), ScanCheckType.PER_REQUEST);
        api.extension().registerUnloadingHandler(() -> {
            stopGen.incrementAndGet();
            if (pool != null) pool.shutdownNow();
            try {
                ResultsTable t = table;
                if (t != null) t.saveNow();
            } catch (Throwable t) {
                api.logging().logToError(TAB + ": could not save results on unload: " + sw(t));
            }
            scanned.clear();
            areaTree.clear();
        });
        api.logging().logToOutput(NAME + " loaded — right-click a 401/403 request and choose "
                + "\"ForbiddenMapper: map the area behind this path\". It maps what exists behind the block and never "
                + "mutates the forbidden request. Tick \"Also map 401/403 responses during active scans\" to let Burp's "
                + "scanner run a bounded map on the 401/403 GET responses it audits.");
    }

    // ------------------------------------------------------------------ UI

    private JComponent buildUi() {
        Font mono = Ui.mono(api);
        customWords = Ui.area(6, Ui.pref(api, "fm.words", "# Extra words, one per line (added to the built-in list).\n"
                + "# Multi-segment words are fine: api/v3/users\n"), mono);
        builtin = new JCheckBox("Use the built-in admin/API list (" + Wordlist.BUILTIN.size() + " words)", Ui.prefBool(api, "fm.builtin", true));
        onlyExisting = new JCheckBox("List only paths that exist", Ui.prefBool(api, "fm.only", true));
        testAlternates = new JCheckBox("Check alternate routes of protected children", Ui.prefBool(api, "fm.alt", true));
        reportIssues = new JCheckBox("Report confirmed gaps as Burp issues", Ui.prefBool(api, "fm.issues", true));
        inScopeOnly = new JCheckBox("Only in-scope targets", Ui.prefBool(api, "fm.scope", true));
        scanEnabled = new JCheckBox("Also map 401/403 responses during active scans (Professional)", Ui.prefBool(api, "fm.scan", false));
        delayMs = new JSpinner(new SpinnerNumberModel(clamp(parseInt(Ui.pref(api, "fm.delay", "0"), 0), 0, 10000), 0, 10000, 50));
        maxRequests = new JSpinner(new SpinnerNumberModel(clamp(parseInt(Ui.pref(api, "fm.max", "800"), 800), 20, 100000), 20, 100000, 50));
        scanMax = new JSpinner(new SpinnerNumberModel(clamp(parseInt(Ui.pref(api, "fm.scanmax", "200"), 200), 30, 1000), 30, 1000, 10));
        depth = new JSpinner(new SpinnerNumberModel(clamp(parseInt(Ui.pref(api, "fm.depth", "1"), 1), 1, 3), 1, 3, 1));
        stats = new JLabel(statsText());
        problem = Ui.plainLabel(" ");
        problem.setForeground(new Color(0xC0, 0x30, 0x30));

        Runnable refresh = () -> { current = snapshot(); showProblems(); };
        javax.swing.event.DocumentListener dl = new javax.swing.event.DocumentListener() {
            @Override public void insertUpdate(javax.swing.event.DocumentEvent e) { refresh.run(); }
            @Override public void removeUpdate(javax.swing.event.DocumentEvent e) { refresh.run(); }
            @Override public void changedUpdate(javax.swing.event.DocumentEvent e) { refresh.run(); }
        };
        customWords.getDocument().addDocumentListener(dl);
        for (JCheckBox b : new JCheckBox[]{builtin, onlyExisting, testAlternates, reportIssues, inScopeOnly, scanEnabled})
            b.addItemListener(e -> refresh.run());
        for (JSpinner sp : new JSpinner[]{delayMs, maxRequests, scanMax, depth}) sp.addChangeListener(e -> refresh.run());

        JButton save = Ui.button("Save settings", e -> saveSettings());
        JButton load = Ui.button("Load word file…", e -> {
            List<String> l = Ui.loadWordlist(Ui.parent(api, customWords));
            if (l != null) customWords.append((customWords.getText().endsWith("\n") ? "" : "\n") + String.join("\n", l) + "\n");
        });
        JButton stop = Ui.button("Stop", e -> {
            stopGen.incrementAndGet();
            log("stop requested — running maps end after their current request.");
        });

        JPanel left = Ui.stack(Ui.titled("Custom words (children to look for under the forbidden path)", Ui.scroll(customWords)),
                Ui.row(load));
        JPanel right = Ui.stack(
                Ui.row(builtin),
                Ui.row(onlyExisting, testAlternates),
                Ui.row(reportIssues, inScopeOnly),
                Ui.field("Delay between requests (ms): ", delayMs),
                Ui.field("Request budget per map: ", maxRequests),
                Ui.field("Levels to map below the base (1-3): ", depth),
                Ui.row(scanEnabled),
                Ui.field("Request budget per area in active scans: ", scanMax),
                Ui.row(save, stop, stats),
                problem);
        JPanel config = new JPanel(new GridLayout(1, 2, 8, 0));
        config.add(left);
        config.add(right);

        ResultsTable table = new ResultsTable(api,
                new String[]{"#", "Area", "Path", "Status", "Length", "Classification", "Confidence", "Detail"},
                new Class<?>[]{Integer.class, String.class, String.class, Integer.class, Integer.class, String.class, String.class, String.class});
        table.persistIn("table");
        table.setReportTitle("ForbiddenMapper — content behind 401/403 and enforcement consistency");
        table.setColumnWidths(45, 240, 240, 55, 65, 130, 85, 460);
        this.table = table;

        DefaultTreeModel treeModel = new DefaultTreeModel(new DefaultMutableTreeNode("Mapped areas"));
        JTree tree = new JTree(treeModel);
        this.treeModel = treeModel;
        this.tree = tree;
        tree.setCellRenderer(new DefaultTreeCellRenderer() {
            private static final long serialVersionUID = 1L;

            @Override
            public Component getTreeCellRendererComponent(JTree t, Object v, boolean sel, boolean exp, boolean leaf, int row, boolean focus) {
                putClientProperty("html.disable", Boolean.TRUE); // labels come from paths and word lists
                return super.getTreeCellRendererComponent(t, v, sel, exp, leaf, row, focus);
            }
        });
        JButton clearTree = Ui.button("Clear tree", e -> { areaTree.clear(); treeFullLogged.set(false); scheduleTree(); });
        JPanel treePanel = new JPanel(new BorderLayout());
        treePanel.add(Ui.row(new JLabel("Existing paths"), clearTree), BorderLayout.NORTH);
        treePanel.add(new JScrollPane(tree), BorderLayout.CENTER);

        JPanel top = new JPanel(new BorderLayout());
        top.add(Ui.header("ForbiddenMapper — map what exists behind a 401/403 and where enforcement is inconsistent",
                "Not a bypass tool: the forbidden request is never mutated. Right-click a forbidden path → <b>map the area "
                        + "behind this path</b>. Random absent siblings teach the oracle what <b>NOT-FOUND</b> looks like, so "
                        + "<b>EXISTS-PROTECTED</b> children are told apart; a <b>PUBLIC</b> child or alternate route under a "
                        + "protected parent is an access-control gap (red)."), BorderLayout.NORTH);
        top.add(config, BorderLayout.CENTER);

        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, treePanel, table);
        split.setResizeWeight(0.25);
        JPanel root = new JPanel(new BorderLayout());
        root.add(top, BorderLayout.NORTH);
        root.add(split, BorderLayout.CENTER);
        current = snapshot();
        showProblems();
        Ui.later(this::rebuildTreeFromRows); // after the persisted rows have been restored
        return root;
    }

    /** Shows the custom words that will be skipped, and an empty word list, under the settings. Must run on the EDT. */
    private void showProblems() {
        List<String> msgs = problems(current);
        problem.setText(msgs.isEmpty() ? " " : String.join(" · ", msgs));
    }

    /** Problems with a settings snapshot that make part of a map be skipped (shown in the tab and in the results). */
    static List<String> problems(Settings s) {
        List<String> out = new ArrayList<>();
        if (!s.rejected().isEmpty()) {
            List<String> shown = s.rejected().subList(0, Math.min(5, s.rejected().size()));
            out.add(s.rejected().size() + " custom word(s) will be skipped: " + String.join(", ", shown)
                    + (s.rejected().size() > shown.size() ? ", …" : ""));
        }
        if (s.words().isEmpty())
            out.add("No words to map: tick the built-in list or add custom words (only the base path will be classified)");
        return out;
    }

    private void saveSettings() {
        current = snapshot();
        showProblems();
        Ui.savePref(api, "fm.words", customWords.getText());
        Ui.savePrefBool(api, "fm.builtin", builtin.isSelected());
        Ui.savePrefBool(api, "fm.only", onlyExisting.isSelected());
        Ui.savePrefBool(api, "fm.alt", testAlternates.isSelected());
        Ui.savePrefBool(api, "fm.issues", reportIssues.isSelected());
        Ui.savePrefBool(api, "fm.scope", inScopeOnly.isSelected());
        Ui.savePrefBool(api, "fm.scan", scanEnabled.isSelected());
        Ui.savePref(api, "fm.delay", String.valueOf(delayMs.getValue()));
        Ui.savePref(api, "fm.max", String.valueOf(maxRequests.getValue()));
        Ui.savePref(api, "fm.scanmax", String.valueOf(scanMax.getValue()));
        Ui.savePref(api, "fm.depth", String.valueOf(depth.getValue()));
    }

    /** Parsing fallback for a stored preference: the default is the intended value for a malformed number. */
    private static int parseInt(String s, int def) {
        try { return Integer.parseInt(s.trim()); } catch (RuntimeException e) { return def; }
    }

    private static int clamp(int v, int lo, int hi) {
        return Math.max(lo, Math.min(hi, v));
    }

    /**
     * Every setting the engine needs, read from the Swing components on the event thread only. Workers and the scan
     * check receive this immutable snapshot, so no Swing component is ever read off the EDT.
     */
    record Settings(List<String> words, List<String> rejected, boolean onlyExisting, boolean alternates, boolean issues,
                    boolean scopeOnly, int delay, int max, int depth, boolean scan, int scanMax) {
        Settings {
            words = List.copyOf(words);
            rejected = List.copyOf(rejected);
        }

        static Settings defaults() {
            return new Settings(Wordlist.BUILTIN, List.of(), true, true, true, true, 0, 800, 1, false, 200);
        }

        static Settings of(boolean builtin, String customWords, boolean onlyExisting, boolean alternates, boolean issues,
                           boolean scopeOnly, int delay, int max, int depth, boolean scan, int scanMax) {
            List<String> words = new ArrayList<>();
            if (builtin) words.addAll(Wordlist.BUILTIN);
            for (String w : Paths.parseWords(customWords)) if (!words.contains(w)) words.add(w);
            return new Settings(words, Paths.rejectedWords(customWords), onlyExisting, alternates, issues, scopeOnly,
                    delay, max, depth, scan, scanMax);
        }
    }

    /** Reads every setting from the Swing components. Must be called on the EDT. */
    Settings snapshot() {
        return Settings.of(builtin.isSelected(), customWords.getText(), onlyExisting.isSelected(),
                testAlternates.isSelected(), reportIssues.isSelected(), inScopeOnly.isSelected(),
                (Integer) delayMs.getValue(), (Integer) maxRequests.getValue(), (Integer) depth.getValue(),
                scanEnabled.isSelected(), (Integer) scanMax.getValue());
    }

    // ------------------------------------------------------------------ engine

    /** Thrown to end a map early (budget reached, stop pressed, unload). */
    static final class StopMapping extends RuntimeException {
        private static final long serialVersionUID = 1L;

        StopMapping(String why) { super(why, null, false, false); }
    }

    /**
     * One map (a context-menu action or one scan-check invocation): its request template, the {@link Http} to send
     * with (Burp's scanner connection for active scans, {@code api.http()} for the menu), its budget and depth, the
     * per-directory oracles and the issues it confirms. Used by one thread; lives only while the map runs.
     */
    final class Job {
        final HttpRequest template;
        final String origin;
        final Settings s;
        final Http http;
        final int max;
        final int depth;
        final int gen = stopGen.get();
        final List<AuditIssue> issues = new ArrayList<>();
        int used;
        final Map<String, Oracle> oracles = new HashMap<>();
        final Map<String, List<HttpRequestResponse>> absentEvidence = new HashMap<>();
        final Set<String> tested = new HashSet<>();
        Probe publicRef;
        HttpRequestResponse publicRefRr;

        Job(HttpRequest req, Settings s, Http http, int max, int depth) {
            this.template = template(req);
            this.origin = Net.origin(req);
            this.s = s;
            this.http = http;
            this.max = max;
            this.depth = depth;
        }

        HttpRequestResponse send(String path) {
            if (stopGen.get() != gen || Thread.currentThread().isInterrupted()) throw new StopMapping("stopped");
            if (used >= max) throw new StopMapping("request budget of " + max + " reached");
            used++;
            HttpRequestResponse rr = Net.send(http, template.withPath(path));
            probes.incrementAndGet();
            if (!Net.ok(rr)) {
                failures.incrementAndGet();
                api.logging().logToError(TAB + ": no response for " + origin + path + " (classified as UNDETERMINED)");
            }
            if (s.delay > 0) Workers.sleep(s.delay);
            updateStats();
            return rr;
        }

        Oracle oracle(String dir) {
            String d = Paths.normalize(dir);
            Oracle o = oracles.get(d);
            if (o != null) return o;
            List<Probe> samples = new ArrayList<>();
            List<HttpRequestResponse> ev = new ArrayList<>();
            for (int i = 0; i < ABSENT_SAMPLES; i++) {
                String p = Paths.join(d, "fm" + Text.rand(10));
                HttpRequestResponse rr = send(p);
                samples.add(probe(rr, p));
                if (rr != null) ev.add(rr);
            }
            o = new Oracle(d, samples, publicRef);
            oracles.put(d, o);
            absentEvidence.put(d, ev);
            return o;
        }

        void loadPublicRef(String exceptPath) {
            if (publicRef != null || Paths.normalize(exceptPath).equals("/")) return;
            publicRefRr = send("/");
            publicRef = probe(publicRefRr, "/");
        }
    }

    /**
     * The user's request turned into a side-effect-free GET template (same headers, so the same session). Discovery
     * requests are always plain GETs of plain paths; the protection of the base is judged on that GET as well, so a
     * non-GET selection never produces a finding about a method change.
     */
    static HttpRequest template(HttpRequest req) {
        HttpRequest t = req;
        if (!"GET".equalsIgnoreCase(req.method())) {
            t = t.withMethod("GET").withBody("");
            t = Net.removeHeaderAll(t, "Content-Length");
            t = Net.removeHeaderAll(t, "Content-Type");
        }
        for (String h : new String[]{"If-None-Match", "If-Modified-Since", "Range", "If-Range"}) t = Net.removeHeaderAll(t, h);
        return t;
    }

    static Probe probe(HttpRequestResponse rr, String path) {
        if (!Net.ok(rr)) return Probe.none(path);
        String body = Net.body(rr);
        if (body.length() > MAX_BODY) body = body.substring(0, MAX_BODY);
        return new Probe(path, Net.status(rr), body,
                rr.response().headerValue("Content-Type"), rr.response().headerValue("Location"));
    }

    /** A path known to be protected in this map, with its response (the evidence for a gap below it). */
    record Protected(String path, Probe probe, HttpRequestResponse rr) {}

    /** "Map the area behind this path" from the context menu. Runs on the worker pool. */
    void mapFromMenu(HttpRequestResponse selected, Settings s) {
        Job job = new Job(selected.request(), s, api.http(), s.max(), s.depth());
        map(job, selected, "manual");
        if (!s.issues()) return;
        for (AuditIssue i : job.issues) {
            try {
                // A manual map is not a scanner task, so its confirmed findings are added to the site map.
                api.siteMap().add(i);
            } catch (RuntimeException e) {
                api.logging().logToError(TAB + ": could not add the issue \"" + i.name() + "\" for " + i.baseUrl()
                        + " to the site map (Burp issues need Burp Suite Professional; the result is still in the "
                        + "ForbiddenMapper table): " + e);
            }
        }
    }

    /** Maps the area behind one forbidden request with the given job; confirmed issues are collected in the job. */
    void map(Job job, HttpRequestResponse selected, String via) {
        Settings s = job.s;
        HttpRequest req = selected.request();
        String base = Paths.normalize(req.pathWithoutQuery());
        try {
            if (s.scopeOnly && !req.isInScope()) {
                log("skipped " + req.url() + " — not in scope (untick \"Only in-scope targets\" to allow).");
                return;
            }
            log("mapping " + job.origin + base + " (" + via + ") with " + s.words.size() + " words, budget "
                    + job.max + " requests, depth " + job.depth + ".");
            HttpRequestResponse baseRr = Net.ok(selected) && "GET".equalsIgnoreCase(req.method()) ? selected : job.send(base);
            job.tested.add(base);
            Probe baseProbe = probe(baseRr, base);
            job.loadPublicRef(base);

            Verdict baseV;
            Oracle parentOracle = null;
            if (base.equals("/")) {
                baseV = new Verdict(baseProbe.isBlocked() ? Kind.EXISTS_PROTECTED : Kind.PUBLIC, Verdict.Confidence.CERTAIN, "site root");
            } else {
                parentOracle = job.oracle(Paths.parent(base));
                baseV = parentOracle.classify(baseProbe, null);
            }
            boolean baseProtected = baseProbe.isBlocked() || baseV.kind() == Kind.EXISTS_PROTECTED;
            Oracle area = job.oracle(base);
            String areaName = job.origin + base;
            List<String> skipped = problems(s);
            addRow(job, areaName, base, baseRr, baseProbe, baseV,
                    "mapping base · " + baseV.reason() + " · inside: " + area.describe()
                            + (baseProtected ? "" : " · base is not protected, so no enforcement gap can be reported")
                            + (skipped.isEmpty() ? "" : " · SETTINGS: " + String.join(" · ", skipped)),
                    false, evidence(job, baseRr, "Base", parentOracle, null, null));
            for (String p : skipped) log("settings problem while mapping " + areaName + ": " + p);

            Protected guard = baseProtected ? new Protected(base, baseProbe, baseRr) : null;
            List<Protected> protectedFound = new ArrayList<>();
            if (guard != null) protectedFound.add(guard);
            try {
                mapDir(job, areaName, base, guard, s.words, 1, protectedFound);
                if (s.alternates) alternates(job, areaName, base, protectedFound);
                lastNote = "";
            } catch (StopMapping stop) {
                endedEarly(areaName, stop);
            }
            log("map of " + areaName + " done: " + job.used + " requests.");
        } catch (StopMapping stop) {
            endedEarly(job.origin + base, stop);
        } catch (Throwable t) {
            failures.incrementAndGet();
            api.logging().logToError(TAB + ": error mapping " + req.url() + " (" + via + "): " + sw(t));
        } finally {
            updateStats();
            scheduleTree();
        }
    }

    private void mapDir(Job job, String area, String dir, Protected guard, List<String> words, int level,
                        List<Protected> protectedFound) {
        Map<String, Kind> children = new LinkedHashMap<>();
        Map<String, Protected> childGuards = new HashMap<>();
        for (String w : words) {
            String path = Paths.join(dir, w);
            if (!job.tested.add(path)) continue;
            Oracle o = job.oracle(Paths.parent(path));
            HttpRequestResponse rr = job.send(path);
            Probe p = probe(rr, path);
            Verdict v = o.classify(p, guard == null ? null : guard.probe());
            handle(job, area, path, rr, p, v, o, guard, false);
            if (v.kind().exists) {
                children.put(path, v.kind());
                if (v.kind() == Kind.EXISTS_PROTECTED) {
                    Protected pr = new Protected(path, p, rr);
                    protectedFound.add(pr);
                    childGuards.put(path, pr);
                }
            }
        }
        if (level >= job.depth) return;
        List<String> single = new ArrayList<>();
        for (String w : words) if (!w.contains("/")) single.add(w);
        for (Map.Entry<String, Kind> c : children.entrySet()) {
            if (!Paths.parent(c.getKey()).equals(Paths.normalize(dir))) continue;   // recurse into direct children only
            if (c.getValue() == Kind.PUBLIC && Paths.expectedPublic(c.getKey(), "") != null) continue;
            Protected g = childGuards.getOrDefault(c.getKey(), guard);
            mapDir(job, area, c.getKey(), g, single, level + 1, protectedFound);
        }
    }

    private void alternates(Job job, String area, String base, List<Protected> protectedFound) {
        for (Protected pr : new ArrayList<>(protectedFound)) {
            for (String alt : Paths.alternates(base, pr.path())) {
                if (!job.tested.add(alt)) continue;
                Oracle o = job.oracle(Paths.parent(alt));
                HttpRequestResponse rr = job.send(alt);
                Probe p = probe(rr, alt);
                Verdict v = o.classify(p, pr.probe());
                handle(job, area, alt, rr, p, v, o, pr, true);
            }
        }
    }

    /** Records one classified path; raises the enforcement-gap finding when it is confirmed. */
    private void handle(Job job, String area, String path, HttpRequestResponse rr, Probe p, Verdict v, Oracle o,
                        Protected guard, boolean alternate) {
        String detail = (alternate && guard != null ? "alternate route of " + guard.path() + " · " : "") + v.reason();
        boolean finding = false;
        HttpRequestResponse confirm = null;
        if (v.kind() == Kind.PUBLIC && guard != null) {
            String expected = Paths.expectedPublic(path, p.body());
            if (expected != null) {
                detail = "expected public (" + expected + ") · " + detail;
            } else {
                confirm = job.send(path);
                Probe c = probe(confirm, path);
                if (c.is2xx() && Oracle.same(c, p)) {
                    finding = true;
                    detail = (alternate ? "UNPROTECTED ALTERNATE ROUTE: " + guard.path() + " answers " + guard.probe().status()
                            : "UNPROTECTED CHILD: parent " + guard.path() + " answers " + guard.probe().status())
                            + " but this path serves content (" + p.status() + ", confirmed twice) · " + detail;
                } else {
                    detail = "not confirmed on repeat (" + c.status() + ") · " + detail;
                }
            }
        }
        if (v.kind().exists) existing.incrementAndGet();
        if (v.kind().exists || !job.s.onlyExisting) {
            addRow(job, area, path, rr, p, v, detail, finding,
                    evidence(job, rr, alternate ? "Alternate route" : "Probe", o, guard, confirm));
        }
        if (finding) {
            findings.incrementAndGet();
            job.issues.add(issue(job, path, rr, confirm, guard, o, alternate));
        }
        updateStats();
    }

    private LinkedHashMap<String, HttpRequestResponse> evidence(Job job, HttpRequestResponse rr, String label, Oracle o,
                                                                Protected guard, HttpRequestResponse confirm) {
        LinkedHashMap<String, HttpRequestResponse> m = new LinkedHashMap<>();
        if (rr != null) m.put(label, rr);
        if (confirm != null) m.put("Confirmation", confirm);
        if (guard != null && guard.rr() != null && guard.rr() != rr) m.put("Protected: " + guard.path(), guard.rr());
        if (o != null) {
            int i = 1;
            for (HttpRequestResponse a : job.absentEvidence.getOrDefault(o.dir, List.of())) m.put("Absent sibling " + i++, a);
        }
        if (job.publicRefRr != null) m.put("Public reference", job.publicRefRr);
        return m;
    }

    private void addRow(Job job, String area, String path, HttpRequestResponse rr, Probe p, Verdict v, String detail,
                        boolean finding, LinkedHashMap<String, HttpRequestResponse> msgs) {
        ResultsTable table = this.table;
        if (table == null) {
            api.logging().logToError(TAB + ": the results tab is not ready; row for " + job.origin + path + " not shown");
            return;
        }
        Color color = finding ? ResultsTable.RED
                : v.kind() == Kind.EXISTS_PROTECTED ? ResultsTable.YELLOW
                : v.kind().exists ? ResultsTable.GREEN : null;
        table.add(new Object[]{rowNo.incrementAndGet(), area, path, p.status(), Net.length(rr), v.kind().label,
                v.confidence().name().toLowerCase(Locale.ROOT), detail}, color, msgs);
        if (v.kind().exists) {
            putTree(job.origin, path, v.kind().label, p.status(), finding);
            scheduleTree();
        }
    }

    /** "Classify this path": the oracle verdict for one path, without mapping. Runs on the worker pool. */
    void classifyOne(HttpRequestResponse selected, Settings s) {
        HttpRequest req = selected.request();
        String path = Paths.normalize(req.pathWithoutQuery());
        try {
            if (s.scopeOnly && !req.isInScope()) { log("skipped " + req.url() + " — not in scope."); return; }
            Job job = new Job(req, s, api.http(), s.max(), 1);
            HttpRequestResponse rr = Net.ok(selected) && "GET".equalsIgnoreCase(req.method()) ? selected : job.send(path);
            Probe p = probe(rr, path);
            job.loadPublicRef(path);
            Verdict v;
            Oracle o = null;
            if (path.equals("/")) {
                v = new Verdict(Kind.EXISTS_OTHER, Verdict.Confidence.CERTAIN, "site root");
            } else {
                o = job.oracle(Paths.parent(path));
                v = o.classify(p, null);
            }
            if (v.kind().exists) existing.incrementAndGet();
            addRow(job, job.origin + path, path, rr, p, v, "single path · " + v.reason()
                    + (o == null ? "" : " · siblings: " + o.describe()), false, evidence(job, rr, "Probe", o, null, null));
        } catch (StopMapping stop) {
            log("classification of " + path + " ended early: " + stop.getMessage());
        } catch (Throwable t) {
            failures.incrementAndGet();
            api.logging().logToError(TAB + ": error classifying " + req.url() + ": " + sw(t));
        } finally {
            updateStats();
            scheduleTree();
        }
    }

    /** The scanner issue for one confirmed enforcement gap. */
    private AuditIssue issue(Job job, String path, HttpRequestResponse rr, HttpRequestResponse confirm, Protected guard,
                             Oracle o, boolean alternate) {
        List<HttpRequestResponse> absent = job.absentEvidence.getOrDefault(o.dir, List.of());
        String child = Issues.code(path);
        String parent = Issues.code(guard.path());
        String detail = (alternate
                ? "The path " + parent + " is protected (it answers <b>" + guard.probe().status() + "</b>), but the alternate route "
                    + child + " (the same resource name under a different route prefix) serves content (status <b>"
                    + Net.status(rr) + "</b>) to the same session."
                : "The path " + parent + " is protected (it answers <b>" + guard.probe().status() + "</b>), but its child "
                    + child + " serves content (status <b>" + Net.status(rr) + "</b>, " + Net.length(rr)
                    + " bytes) to the same session.")
                + "<br><br>ForbiddenMapper compared the answer with " + absent.size() + " random, non-existent sibling paths ("
                + Text.html(o.describe()) + ") and with the site's public home page: the response is neither a not-found "
                + "page nor a catch-all page, and the request was repeated with the same result. No path tricks or header "
                + "mutations were used; this is the ordinary route."
                + (alternate ? "<br><br>Check that this route returns the same data as the protected one; if it does, "
                    + "authorization is enforced on one route but not on the other." : "");
        return Issues.issue(alternate ? ISSUE_ALT : ISSUE_CHILD, detail,
                    "Enforce authorization in the application for every route and every resource below a protected area, "
                            + "ideally with one deny-by-default rule on the area (and on every API prefix that exposes the same "
                            + "data) rather than per-page checks.",
                    "Access control that is applied to a page or prefix but not to everything below it (or to only one of "
                            + "several routes to the same data) exposes protected functionality and data to users who are "
                            + "correctly refused at the parent. Content discovery behind a 401/403 finds such gaps.",
                    rr, alternate ? AuditIssueSeverity.MEDIUM : AuditIssueSeverity.HIGH,
                    alternate ? AuditIssueConfidence.TENTATIVE : AuditIssueConfidence.FIRM,
                    guard.rr(), rr, confirm, absent.isEmpty() ? null : absent.get(0));
    }

    // ------------------------------------------------------------------ scanner

    /** True when the scan check should map the area behind this base request/response. */
    static boolean scannable(HttpRequestResponse base) {
        if (base == null || base.request() == null || !Net.ok(base)) return false;
        if (!"GET".equalsIgnoreCase(base.request().method())) return false;
        int st = Net.status(base);
        return st == 401 || st == 403;
    }

    /**
     * Active scan check (Burp Suite Professional), opt-in: when Burp's scanner audits a GET that answers 401/403, the
     * same engine as the context-menu action maps one level below it with the scan budget, and the confirmed gaps are
     * returned to Burp, which manages scheduling, de-duplication and the issue lifecycle. Each area is mapped once per
     * session. Rows also appear in the ForbiddenMapper table with their evidence.
     */
    private final class Active implements ActiveScanCheck {
        @Override public String checkName() { return "ForbiddenMapper 401/403 access control map"; }

        @Override
        public AuditResult doCheck(HttpRequestResponse base, AuditInsertionPoint ip, Http http) {
            Settings s = current;
            if (!s.scan() || !scannable(base)) return AuditResult.auditResult();
            String key = Net.origin(base.request()) + Paths.normalize(base.request().pathWithoutQuery());
            if (!scanned.add(key)) return AuditResult.auditResult();
            Job job = new Job(base.request(), s, http, s.scanMax(), 1);
            map(job, base, "active scan");
            return AuditResult.auditResult(job.issues);
        }

        @Override
        public ConsolidationAction consolidateIssues(AuditIssue existing, AuditIssue newIssue) {
            return Issues.consolidate(existing, newIssue);
        }
    }

    // ------------------------------------------------------------------ tree

    /** A tree node's label: the path segment it stands for, plus the classification once known. */
    private static final class Item {
        final String seg;
        String text;

        Item(String seg) { this.seg = seg; this.text = seg; }

        @Override public String toString() { return text; }
    }

    private void scheduleTree() {
        if (treePending.compareAndSet(false, true)) Ui.later(() -> { treePending.set(false); rebuildTree(); });
    }

    private void putTree(String origin, String path, String kind, int status, boolean finding) {
        if (!areaTree.put(origin, path, kind, status, finding) && treeFullLogged.compareAndSet(false, true))
            api.logging().logToError(TAB + ": the tree view holds " + AreaTree.MAX_ENTRIES + " paths; further paths "
                    + "are listed in the results table only (Clear tree to reset).");
    }

    private void rebuildTree() {
        DefaultTreeModel treeModel = this.treeModel;
        JTree tree = this.tree;
        if (treeModel == null || tree == null) return;
        DefaultMutableTreeNode root = new DefaultMutableTreeNode("Mapped areas");
        for (AreaTree.Entry e : areaTree.entries()) {
            DefaultMutableTreeNode node = child(root, e.origin());
            for (String seg : Paths.segments(e.path())) node = child(node, seg);
            Item it = (Item) node.getUserObject();
            it.text = (e.path().equals("/") ? "/" : it.seg) + "  " + e.annotation();
        }
        treeModel.setRoot(root);
        for (int i = 0; i < tree.getRowCount() && i < 2000; i++) tree.expandRow(i);
    }

    private static DefaultMutableTreeNode child(DefaultMutableTreeNode parent, String seg) {
        for (int i = 0; i < parent.getChildCount(); i++) {
            DefaultMutableTreeNode c = (DefaultMutableTreeNode) parent.getChildAt(i);
            if (c.getUserObject() instanceof Item it && it.seg.equals(seg)) return c;
        }
        DefaultMutableTreeNode c = new DefaultMutableTreeNode(new Item(seg));
        parent.add(c);
        return c;
    }

    /** Rebuilds the tree from the persisted table rows (results survive a Burp restart). */
    private void rebuildTreeFromRows() {
        ResultsTable table = this.table;
        if (table == null) return;
        try {
            for (ResultsTable.Row r : table.rows()) {
                Kind k = Kind.fromLabel(String.valueOf(r.value(5)));
                if (k == null || !k.exists) continue;
                String area = String.valueOf(r.value(1));
                int s = area.indexOf("://");
                int slash = s < 0 ? -1 : area.indexOf('/', s + 3);
                String origin = slash < 0 ? area : area.substring(0, slash);
                putTree(origin, String.valueOf(r.value(2)), k.label, parseInt(String.valueOf(r.value(3)), -1),
                        String.valueOf(r.value(7)).startsWith("UNPROTECTED"));
            }
        } catch (RuntimeException e) {
            api.logging().logToError(TAB + ": could not rebuild the tree from the saved results: " + sw(e));
        }
        rebuildTree();
    }

    /** The tree as text lines (for tests and debugging). */
    List<String> treeLines() {
        return areaTree.lines();
    }

    // ------------------------------------------------------------------ misc

    private String statsText() {
        String note = lastNote;
        return "Requests: " + probes.get() + " | Existing: " + existing.get() + " | Unprotected: " + findings.get()
                + " | Failed: " + failures.get() + (note.isEmpty() ? "" : " | " + note);
    }

    /** A map that stopped before it finished is reported in the tab, not only in the output log. */
    private void endedEarly(String area, StopMapping stop) {
        lastNote = "map of " + area + " incomplete: " + stop.getMessage();
        log("map of " + area + " ended early: " + stop.getMessage() + " (children after this point were not requested).");
        updateStats();
    }

    private void updateStats() {
        JLabel l = stats;
        if (l == null) return;
        String t = statsText();
        Ui.later(() -> l.setText(t));
    }

    private void log(String s) { api.logging().logToOutput(TAB + ": " + s); }

    private static String sw(Throwable t) {
        java.io.StringWriter w = new java.io.StringWriter();
        t.printStackTrace(new java.io.PrintWriter(w));
        return w.toString();
    }

    private final class Menu implements ContextMenuItemsProvider {
        @Override
        public List<Component> provideMenuItems(ContextMenuEvent event) {
            List<HttpRequestResponse> sel = new ArrayList<>();
            for (HttpRequestResponse rr : event.selectedRequestResponses()) if (rr != null) sel.add(rr);
            event.messageEditorRequestResponse().ifPresent(m -> sel.add(m.requestResponse()));
            if (sel.isEmpty()) return List.of();
            JMenuItem map = new JMenuItem("ForbiddenMapper: map the area behind this path (" + sel.size() + ")");
            map.addActionListener(e -> {
                // Runs on the EDT: capture every setting here, the worker threads never touch Swing components.
                Settings s = customWords == null ? current : snapshot();
                for (HttpRequestResponse rr : sel) Workers.run(api, pool, () -> mapFromMenu(rr, s));
            });
            JMenuItem one = new JMenuItem("ForbiddenMapper: classify this path (exists / absent)");
            one.addActionListener(e -> {
                Settings s = customWords == null ? current : snapshot();
                for (HttpRequestResponse rr : sel) Workers.run(api, pool, () -> classifyOne(rr, s));
            });
            return List.of(map, one);
        }
    }
}

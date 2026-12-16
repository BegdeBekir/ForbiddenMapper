package io.github.begdebekir.burp.common;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.HttpResponseEditor;

import javax.swing.*;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.TableRowSorter;
import java.awt.*;
import java.awt.datatransfer.StringSelection;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;

/**
 * Sortable results table with Burp's native request/response viewers below it.
 * Each row may carry several request/response pairs (e.g. "Original",
 * "Low-priv", "Unauth"), shown as tabs in the viewer.
 */
public class ResultsTable extends JPanel {
    public static final Color RED = new Color(255, 120, 120, 110);
    public static final Color ORANGE = new Color(255, 180, 90, 110);
    public static final Color YELLOW = new Color(255, 230, 110, 110);
    public static final Color GREEN = new Color(120, 220, 140, 90);

    private final MontoyaApi api;
    private final Model model;
    private final JTable table;
    private final JTabbedPane viewer = new JTabbedPane();
    private final JLabel count = new JLabel("0 rows");
    private final Map<String, HttpRequestEditor> reqEditors = new LinkedHashMap<>();
    private final Map<String, HttpResponseEditor> respEditors = new LinkedHashMap<>();
    private final JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 2));

    /** At most this many (most recent) rows are kept in the Burp project file. */
    public static final int MAX_PERSISTED_ROWS = 1000;
    private static final String SEP = String.valueOf((char) 31);
    private static final String LSEP = String.valueOf((char) 30);
    private volatile burp.api.montoya.persistence.PersistedObject store;
    private String storeKey;
    private javax.swing.Timer saveTimer;
    private String reportTitle;

    public static final class Row {
        final Object[] values;
        final Color color;
        final LinkedHashMap<String, HttpRequestResponse> messages;

        Row(Object[] values, Color color, LinkedHashMap<String, HttpRequestResponse> messages) {
            this.values = values;
            this.color = color;
            this.messages = messages;
        }

        public Object value(int i) {
            return values[i];
        }

        public Map<String, HttpRequestResponse> messages() {
            return messages;
        }
    }

    private static final class Model extends AbstractTableModel {
        final String[] cols;
        final Class<?>[] types;
        /** Written only on the EDT; synchronized so worker threads can take consistent snapshots. */
        final List<Row> rows = java.util.Collections.synchronizedList(new ArrayList<>());

        Model(String[] cols, Class<?>[] types) {
            this.cols = cols;
            this.types = types;
        }

        public int getRowCount() { return rows.size(); }
        public int getColumnCount() { return cols.length; }
        public String getColumnName(int c) { return cols[c]; }
        public Class<?> getColumnClass(int c) { return types[c]; }
        public Object getValueAt(int r, int c) { return rows.get(r).values[c]; }
    }

    public ResultsTable(MontoyaApi api, String[] columns, Class<?>[] types) {
        super(new BorderLayout());
        this.api = api;
        this.model = new Model(columns, types);
        this.table = new JTable(model);
        table.setAutoCreateRowSorter(false);
        table.setRowSorter(new TableRowSorter<>(model));
        table.setSelectionMode(ListSelectionModel.MULTIPLE_INTERVAL_SELECTION);
        table.setFillsViewportHeight(true);
        DefaultTableCellRenderer renderer = new DefaultTableCellRenderer() {
            @Override
            public Component getTableCellRendererComponent(JTable t, Object v, boolean sel, boolean focus, int row, int col) {
                putClientProperty("html.disable", Boolean.TRUE); // before setText: cell text comes from HTTP traffic
                Component c = super.getTableCellRendererComponent(t, v, sel, focus, row, col);
                if (!sel) {
                    Row r = model.rows.get(t.convertRowIndexToModel(row));
                    c.setBackground(r.color != null ? blend(t.getBackground(), r.color) : t.getBackground());
                }
                if (v instanceof Number) setHorizontalAlignment(SwingConstants.RIGHT);
                else setHorizontalAlignment(SwingConstants.LEFT);
                return c;
            }
        };
        table.setDefaultRenderer(Object.class, renderer);
        table.setDefaultRenderer(String.class, renderer);
        table.setDefaultRenderer(Integer.class, renderer);
        table.setDefaultRenderer(Long.class, renderer);
        table.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) showSelected();
        });
        table.addMouseListener(new MouseAdapter() {
            @Override public void mousePressed(MouseEvent e) { popup(e); }
            @Override public void mouseReleased(MouseEvent e) { popup(e); }
        });

        JButton clear = new JButton("Clear");
        clear.addActionListener(e -> clear());
        JButton export = new JButton("Export CSV");
        export.addActionListener(e -> exportCsv());
        JButton report = new JButton("Export report…");
        report.setToolTipText("Write an HTML (or Markdown, if the file name ends in .md) report with every finding and its request/response evidence.");
        report.addActionListener(e -> chooseReport());
        toolbar.add(count);
        toolbar.add(clear);
        toolbar.add(export);
        toolbar.add(report);

        JPanel top = new JPanel(new BorderLayout());
        top.add(toolbar, BorderLayout.NORTH);
        top.add(new JScrollPane(table), BorderLayout.CENTER);
        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, top, viewer);
        split.setResizeWeight(0.45);
        add(split, BorderLayout.CENTER);
    }

    /** Extra buttons next to Clear / Export. */
    public void addToolbarComponent(Component c) {
        toolbar.add(c);
    }

    public void setColumnWidths(int... widths) {
        SwingUtilities.invokeLater(() -> {
            for (int i = 0; i < widths.length && i < table.getColumnCount(); i++) {
                table.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
            }
        });
    }

    /** Thread-safe: may be called from worker threads. */
    public void add(Object[] values, Color color, LinkedHashMap<String, HttpRequestResponse> messages) {
        addRow(new Row(values, color, onDisk(messages)), true);
    }

    /**
     * Evidence is kept in Burp temporary files rather than in memory, so long sessions on large projects do not exhaust
     * the heap (BApp Store "copes with large projects").
     */
    private static LinkedHashMap<String, HttpRequestResponse> onDisk(LinkedHashMap<String, HttpRequestResponse> messages) {
        LinkedHashMap<String, HttpRequestResponse> out = new LinkedHashMap<>();
        if (messages == null) return out;
        for (Map.Entry<String, HttpRequestResponse> e : messages.entrySet()) {
            HttpRequestResponse rr = e.getValue();
            if (rr == null) continue;
            try {
                rr = rr.copyToTempFile();
            } catch (Throwable ignored) {
                // keep the in-memory copy
            }
            out.put(e.getKey(), rr);
        }
        return out;
    }

    private void addRow(Row row, boolean persist) {
        SwingUtilities.invokeLater(() -> {
            model.rows.add(row);
            int i = model.rows.size() - 1;
            model.fireTableRowsInserted(i, i);
            count.setText(model.rows.size() + " rows");
            if (persist) dirty();
        });
    }

    // ---------------------------------------------------------------- project persistence

    /**
     * Keeps this table's rows (and their request/response evidence) in the Burp project file under {@code key}, and
     * restores the rows saved there before. Results therefore survive a Burp restart or an extension reload.
     */
    public void persistIn(String key) {
        try {
            burp.api.montoya.persistence.PersistedObject root = api.persistence().extensionData();
            if (root == null) return;
            storeKey = "results." + key;
            restore(root);
            store = root;
            api.extension().registerUnloadingHandler(() -> {
                if (saveTimer != null) saveTimer.stop();
                try {
                    saveNow();
                } catch (Throwable t) {
                    api.logging().logToError("Could not save results: " + t, t);
                }
            });
        } catch (Throwable t) {
            store = null; // e.g. a temporary project without extension data
            api.logging().logToOutput("Results will not be saved in this project (" + t + "); export a report to keep them.");
        }
    }

    private void dirty() {
        if (store == null) return;
        if (saveTimer == null) {
            saveTimer = new javax.swing.Timer(1500, e -> saveNow());
            saveTimer.setRepeats(false);
        }
        saveTimer.restart();
    }

    /**
     * Writes the rows to the project file now (normally done automatically 1.5 s after the last change).
     * <p>
     * Rows are appended on the Swing event thread, so when called from any other thread (for example Burp's unload
     * thread) the save runs on the event thread, after every row addition queued before it. A bounded wait keeps an
     * unresponsive event thread from blocking unload; in that case the save falls back to a synchronized snapshot.
     */
    public void saveNow() {
        if (SwingUtilities.isEventDispatchThread()) {
            saveSnapshot();
            return;
        }
        java.util.concurrent.FutureTask<Void> task = new java.util.concurrent.FutureTask<>(this::saveSnapshot, null);
        SwingUtilities.invokeLater(task);
        try {
            task.get(10, java.util.concurrent.TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            api.logging().logToError("Saving results was interrupted; saving the current snapshot instead.");
            saveSnapshot();
        } catch (java.util.concurrent.TimeoutException e) {
            api.logging().logToError("The Swing event thread did not respond within 10 s; saving the current snapshot of the results instead.");
            saveSnapshot();
        } catch (java.util.concurrent.ExecutionException e) {
            api.logging().logToError("Could not save results to the project: " + e.getCause(), e.getCause());
        }
    }

    private void saveSnapshot() {
        burp.api.montoya.persistence.PersistedObject root = store;
        if (root == null) return;
        try {
            List<Row> all = rows();
            List<Row> keep = all.size() > MAX_PERSISTED_ROWS ? all.subList(all.size() - MAX_PERSISTED_ROWS, all.size()) : all;
            burp.api.montoya.persistence.PersistedList<String> enc = burp.api.montoya.persistence.PersistedList.persistedStringList();
            burp.api.montoya.persistence.PersistedList<HttpRequestResponse> msgs = burp.api.montoya.persistence.PersistedList.persistedHttpRequestResponseList();
            for (Row r : keep) {
                List<String> labels = new ArrayList<>();
                for (Map.Entry<String, HttpRequestResponse> e : r.messages.entrySet()) {
                    if (e.getValue() == null || e.getValue().request() == null) continue;
                    labels.add(clean(e.getKey()));
                    msgs.add(e.getValue());
                }
                enc.add(encode(r, labels));
            }
            burp.api.montoya.persistence.PersistedObject o = burp.api.montoya.persistence.PersistedObject.persistedObject();
            o.setInteger("columns", model.cols.length);
            o.setStringList("rows", enc);
            o.setHttpRequestResponseList("messages", msgs);
            root.setChildObject(storeKey, o);
        } catch (Throwable t) {
            try { api.logging().logToError("Could not save results to the project: " + t, t); } catch (Throwable ignored) { }
        }
    }

    private void restore(burp.api.montoya.persistence.PersistedObject root) {
        burp.api.montoya.persistence.PersistedObject o = root.getChildObject(storeKey);
        if (o == null) return;
        Integer cols = o.getInteger("columns");
        List<String> enc = o.getStringList("rows");
        List<HttpRequestResponse> msgs = o.getHttpRequestResponseList("messages");
        if (cols == null || cols != model.cols.length || enc == null) return;
        int mi = 0;
        for (String s : enc) {
            String[] p = s.split(SEP, -1);
            if (p.length != cols + 2) return; // unknown format: stop rather than misalign the evidence
            LinkedHashMap<String, HttpRequestResponse> m = new LinkedHashMap<>();
            if (!p[cols + 1].isEmpty()) {
                for (String label : p[cols + 1].split(LSEP, -1)) {
                    if (msgs == null || mi >= msgs.size()) return;
                    m.put(label, msgs.get(mi++));
                }
            }
            Object[] values = new Object[cols];
            for (int i = 0; i < cols; i++) values[i] = decodeValue(p[i]);
            Color c = null;
            if (p[cols].length() > 1) {
                try { c = new Color((int) Long.parseLong(p[cols].substring(1)), true); } catch (NumberFormatException ignored) { }
            }
            addRow(new Row(values, c, m), false);
        }
    }

    private static String clean(String s) {
        return s == null ? "" : s.replace(SEP, " ").replace(LSEP, " ");
    }

    static String encode(Row r, List<String> labels) {
        StringBuilder sb = new StringBuilder();
        for (Object v : r.values) {
            if (v == null) sb.append('n');
            else if (v instanceof Integer) sb.append('i').append(v);
            else if (v instanceof Long) sb.append('l').append(v);
            else sb.append('s').append(clean(String.valueOf(v)));
            sb.append(SEP);
        }
        sb.append('c').append(r.color == null ? "" : String.valueOf(r.color.getRGB())).append(SEP);
        sb.append(String.join(LSEP, labels));
        return sb.toString();
    }

    static Object decodeValue(String s) {
        if (s.isEmpty() || s.charAt(0) == 'n') return null;
        String v = s.substring(1);
        try {
            if (s.charAt(0) == 'i') return Integer.parseInt(v);
            if (s.charAt(0) == 'l') return Long.parseLong(v);
        } catch (NumberFormatException ignored) {
            return v;
        }
        return v;
    }

    // ---------------------------------------------------------------- reports

    /** Title used in exported reports; defaults to the extension's JAR name. */
    public void setReportTitle(String title) {
        this.reportTitle = title;
    }

    String reportTitle() {
        if (reportTitle != null) return reportTitle;
        try {
            String f = api.extension().filename();
            if (f != null && !f.isBlank()) return new File(f).getName().replaceAll("(?i)\\.jar$", "");
        } catch (Throwable ignored) { }
        return "Burp extension";
    }

    private void chooseReport() {
        JFileChooser fc = new JFileChooser();
        fc.setSelectedFile(new File(reportTitle().replaceAll("[^A-Za-z0-9._-]", "_") + "-report.html"));
        if (fc.showSaveDialog(Ui.parent(api, this)) != JFileChooser.APPROVE_OPTION) return;
        try {
            exportReport(fc.getSelectedFile());
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(Ui.parent(api, this), "Export failed: " + ex.getMessage());
        }
    }

    /** Writes a report: Markdown when the file name ends in .md, HTML otherwise. */
    public void exportReport(File f) throws java.io.IOException {
        boolean md = f.getName().toLowerCase().endsWith(".md");
        String title = reportTitle();
        Files.writeString(f.toPath(), md ? Report.markdown(title, model.cols, rows()) : Report.html(title, model.cols, rows()), StandardCharsets.UTF_8);
    }

    /** Renders table rows as a stand-alone HTML or Markdown report with request/response evidence for highlighted rows. */
    public static final class Report {
        static final int MAX_EVIDENCE_ROWS = 200;
        static final int MAX_MESSAGE_CHARS = 4000;

        private Report() { }

        static String level(Color c) {
            if (c == null) return "Info";
            if (c.equals(RED)) return "High";
            if (c.equals(ORANGE)) return "Medium";
            if (c.equals(YELLOW)) return "Low";
            if (c.equals(GREEN)) return "Pass";
            return "Note";
        }

        static boolean evidence(Row r) {
            String l = level(r.color);
            return (l.equals("High") || l.equals("Medium") || l.equals("Low")) && !r.messages.isEmpty();
        }

        static String text(HttpRequestResponse rr, boolean request) {
            try {
                String s = request ? (rr.request() == null ? "" : rr.request().toString()) : (rr.response() == null ? "(no response)" : rr.response().toString());
                return s.length() > MAX_MESSAGE_CHARS ? s.substring(0, MAX_MESSAGE_CHARS) + "\n… (" + (s.length() - MAX_MESSAGE_CHARS) + " more characters)" : s;
            } catch (Exception e) {
                return "(unavailable)";
            }
        }

        static Map<String, Integer> counts(List<Row> rows) {
            Map<String, Integer> m = new LinkedHashMap<>();
            for (String l : new String[]{"High", "Medium", "Low", "Pass", "Info", "Note"}) m.put(l, 0);
            for (Row r : rows) m.merge(level(r.color), 1, Integer::sum);
            m.values().removeIf(v -> v == 0);
            return m;
        }

        static String esc(Object o) {
            return String.valueOf(o == null ? "" : o).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
        }

        public static String html(String title, String[] cols, List<Row> rows) {
            String when = java.time.ZonedDateTime.now().format(java.time.format.DateTimeFormatter.RFC_1123_DATE_TIME);
            StringBuilder sb = new StringBuilder("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>").append(esc(title)).append(" report</title><style>")
                    .append("body{font:14px/1.45 system-ui,Segoe UI,Arial,sans-serif;margin:24px;color:#1d1d1f}h1{margin:0 0 4px}small{color:#666}")
                    .append("table{border-collapse:collapse;width:100%;margin:16px 0}th,td{border:1px solid #ddd;padding:5px 8px;text-align:left;vertical-align:top;word-break:break-word}")
                    .append("th{background:#f3f3f3}tr.High td{background:#ffd9d9}tr.Medium td{background:#ffe8cc}tr.Low td{background:#fff6c8}tr.Pass td{background:#ddf5e2}")
                    .append(".pill{display:inline-block;padding:2px 10px;border-radius:10px;margin-right:6px;background:#eee}")
                    .append("pre{background:#f7f7f7;border:1px solid #e3e3e3;padding:8px;overflow:auto;max-height:420px;white-space:pre-wrap}details{margin:8px 0}</style></head><body>");
            sb.append("<h1>").append(esc(title)).append(" report</h1><small>Generated ").append(esc(when)).append(" · ").append(rows.size()).append(" rows</small><p>");
            for (Map.Entry<String, Integer> e : counts(rows).entrySet())
                sb.append("<span class=\"pill\">").append(esc(e.getKey())).append(": ").append(e.getValue()).append("</span>");
            sb.append("</p><table><tr><th>Level</th>");
            for (String c : cols) sb.append("<th>").append(esc(c)).append("</th>");
            sb.append("</tr>");
            for (Row r : rows) {
                String l = level(r.color);
                sb.append("<tr class=\"").append(l).append("\"><td>").append(l).append("</td>");
                for (Object v : r.values) sb.append("<td>").append(esc(v)).append("</td>");
                sb.append("</tr>");
            }
            sb.append("</table>");
            int n = 0;
            for (Row r : rows) {
                if (!evidence(r)) continue;
                if (n++ == 0) sb.append("<h2>Evidence</h2>");
                if (n > MAX_EVIDENCE_ROWS) { sb.append("<p>… evidence for further rows omitted.</p>"); break; }
                sb.append("<h3>").append(esc(level(r.color))).append(" · ").append(esc(r.values.length > 1 ? r.values[1] : "")).append(r.values.length > 2 ? " · " + esc(r.values[2]) : "").append("</h3>");
                for (Map.Entry<String, HttpRequestResponse> e : r.messages.entrySet()) {
                    sb.append("<details><summary>").append(esc(e.getKey())).append("</summary><p>Request</p><pre>").append(esc(text(e.getValue(), true)))
                            .append("</pre><p>Response</p><pre>").append(esc(text(e.getValue(), false))).append("</pre></details>");
                }
            }
            return sb.append("</body></html>").toString();
        }

        static String mdCell(Object o) {
            return String.valueOf(o == null ? "" : o).replace("|", "\\|").replace("\r", " ").replace("\n", " ");
        }

        public static String markdown(String title, String[] cols, List<Row> rows) {
            StringBuilder sb = new StringBuilder("# ").append(title).append(" report\n\nGenerated ")
                    .append(java.time.ZonedDateTime.now().format(java.time.format.DateTimeFormatter.RFC_1123_DATE_TIME)).append(" · ").append(rows.size()).append(" rows\n\n");
            for (Map.Entry<String, Integer> e : counts(rows).entrySet()) sb.append("- **").append(e.getKey()).append("**: ").append(e.getValue()).append('\n');
            sb.append("\n| Level |");
            for (String c : cols) sb.append(' ').append(mdCell(c)).append(" |");
            sb.append("\n|---|");
            for (int i = 0; i < cols.length; i++) sb.append("---|");
            sb.append('\n');
            for (Row r : rows) {
                sb.append("| ").append(level(r.color)).append(" |");
                for (Object v : r.values) sb.append(' ').append(mdCell(v)).append(" |");
                sb.append('\n');
            }
            int n = 0;
            for (Row r : rows) {
                if (!evidence(r)) continue;
                if (n++ == 0) sb.append("\n## Evidence\n");
                if (n > MAX_EVIDENCE_ROWS) { sb.append("\n… evidence for further rows omitted.\n"); break; }
                sb.append("\n### ").append(level(r.color)).append(" · ").append(mdCell(r.values.length > 1 ? r.values[1] : "")).append(r.values.length > 2 ? " · " + mdCell(r.values[2]) : "").append('\n');
                for (Map.Entry<String, HttpRequestResponse> e : r.messages.entrySet()) {
                    sb.append("\n**").append(mdCell(e.getKey())).append("**\n\n````http\n").append(text(e.getValue(), true)).append("\n````\n\n````http\n")
                            .append(text(e.getValue(), false)).append("\n````\n");
                }
            }
            return sb.toString();
        }
    }

    public void add(Object[] values, Color color, String label, HttpRequestResponse rr) {
        LinkedHashMap<String, HttpRequestResponse> m = new LinkedHashMap<>();
        if (rr != null) m.put(label, rr);
        add(values, color, m);
    }

    public void clear() {
        SwingUtilities.invokeLater(() -> {
            model.rows.clear();
            model.fireTableDataChanged();
            count.setText("0 rows");
            viewer.removeAll();
            dirty();
        });
    }

    /** A snapshot of the rows; safe to call from any thread. */
    public List<Row> rows() {
        synchronized (model.rows) {
            return new ArrayList<>(model.rows);
        }
    }

    public int rowCount() {
        return model.rows.size();
    }

    public boolean anyRow(Predicate<Row> p) {
        for (Row r : rows()) if (p.test(r)) return true;
        return false;
    }

    private void showSelected() {
        int v = table.getSelectedRow();
        int selectedTab = viewer.getSelectedIndex();
        viewer.removeAll();
        if (v < 0) return;
        Row row = model.rows.get(table.convertRowIndexToModel(v));
        for (Map.Entry<String, HttpRequestResponse> e : row.messages.entrySet()) {
            String label = e.getKey();
            HttpRequestEditor re = reqEditors.computeIfAbsent(label,
                    k -> api.userInterface().createHttpRequestEditor(EditorOptions.READ_ONLY));
            HttpResponseEditor rs = respEditors.computeIfAbsent(label,
                    k -> api.userInterface().createHttpResponseEditor(EditorOptions.READ_ONLY));
            HttpRequestResponse rr = e.getValue();
            if (rr.request() != null) re.setRequest(rr.request());
            if (rr.response() != null) rs.setResponse(rr.response());
            else rs.setResponse(burp.api.montoya.http.message.responses.HttpResponse.httpResponse(""));
            JSplitPane sp = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, re.uiComponent(), rs.uiComponent());
            sp.setResizeWeight(0.5);
            viewer.addTab(label, sp);
        }
        if (selectedTab >= 0 && selectedTab < viewer.getTabCount()) viewer.setSelectedIndex(selectedTab);
    }

    private List<Row> selectedRows() {
        List<Row> out = new ArrayList<>();
        for (int v : table.getSelectedRows()) out.add(model.rows.get(table.convertRowIndexToModel(v)));
        return out;
    }

    private HttpRequestResponse currentMessage(Row r) {
        int tab = viewer.getSelectedIndex();
        List<HttpRequestResponse> l = new ArrayList<>(r.messages.values());
        if (l.isEmpty()) return null;
        return tab >= 0 && tab < l.size() ? l.get(tab) : l.get(l.size() - 1);
    }

    private void popup(MouseEvent e) {
        if (!e.isPopupTrigger()) return;
        int v = table.rowAtPoint(e.getPoint());
        if (v >= 0 && !table.isRowSelected(v)) table.setRowSelectionInterval(v, v);
        JPopupMenu m = new JPopupMenu();
        JMenuItem rep = new JMenuItem("Send to Repeater");
        rep.addActionListener(a -> {
            for (Row r : selectedRows()) {
                HttpRequestResponse rr = currentMessage(r);
                if (rr != null) api.repeater().sendToRepeater(rr.request());
            }
        });
        JMenuItem org = new JMenuItem("Send to Organizer");
        org.addActionListener(a -> {
            for (Row r : selectedRows()) {
                HttpRequestResponse rr = currentMessage(r);
                if (rr != null) api.organizer().sendToOrganizer(rr);
            }
        });
        JMenuItem copy = new JMenuItem("Copy URL(s)");
        copy.addActionListener(a -> {
            StringBuilder sb = new StringBuilder();
            for (Row r : selectedRows()) {
                HttpRequestResponse rr = currentMessage(r);
                if (rr != null) sb.append(rr.request().url()).append('\n');
            }
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(sb.toString()), null);
        });
        JMenuItem copyRow = new JMenuItem("Copy row(s) as text");
        copyRow.addActionListener(a -> {
            StringBuilder sb = new StringBuilder();
            for (Row r : selectedRows()) {
                for (int i = 0; i < r.values.length; i++) sb.append(i > 0 ? "\t" : "").append(r.values[i]);
                sb.append('\n');
            }
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(sb.toString()), null);
        });
        JMenuItem del = new JMenuItem("Remove row(s)");
        del.addActionListener(a -> {
            model.rows.removeAll(selectedRows());
            model.fireTableDataChanged();
            count.setText(model.rows.size() + " rows");
            dirty();
        });
        m.add(rep);
        m.add(org);
        m.addSeparator();
        m.add(copy);
        m.add(copyRow);
        m.addSeparator();
        m.add(del);
        m.show(e.getComponent(), e.getX(), e.getY());
    }

    private void exportCsv() {
        JFileChooser fc = new JFileChooser();
        fc.setSelectedFile(new File("results.csv"));
        if (fc.showSaveDialog(Ui.parent(api, this)) != JFileChooser.APPROVE_OPTION) return;
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < model.cols.length; i++) sb.append(i > 0 ? "," : "").append(csv(model.cols[i]));
        sb.append('\n');
        for (Row r : rows()) {
            for (int i = 0; i < r.values.length; i++) sb.append(i > 0 ? "," : "").append(csv(String.valueOf(r.values[i])));
            sb.append('\n');
        }
        try {
            Files.writeString(fc.getSelectedFile().toPath(), sb.toString(), StandardCharsets.UTF_8);
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(Ui.parent(api, this), "Export failed: " + ex.getMessage());
        }
    }

    private static String csv(String s) {
        if (s == null) return "";
        return (s.contains(",") || s.contains("\"") || s.contains("\n")) ? "\"" + s.replace("\"", "\"\"") + "\"" : s;
    }

    private static Color blend(Color base, Color overlay) {
        float a = overlay.getAlpha() / 255f;
        return new Color(
                Math.round(overlay.getRed() * a + base.getRed() * (1 - a)),
                Math.round(overlay.getGreen() * a + base.getGreen() * (1 - a)),
                Math.round(overlay.getBlue() * a + base.getBlue() * (1 - a)));
    }
}

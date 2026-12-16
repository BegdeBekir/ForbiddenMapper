package io.github.begdebekir.burp.forbiddenmapper;

import io.github.begdebekir.burp.test.T;

import java.util.HashSet;
import java.util.List;

/** Offline unit tests of the pure logic: path helpers, word-list parsing, the exists-vs-absent oracle, alternate
 *  routes, "expected public" rules and the area tree. Request-level behaviour is covered by the end-to-end test. */
public final class SelfTest {

    static final String NOT_FOUND_PAGE = "<html><body><h1>Not Found</h1><p>The page %s could not be found on this server.</p></body></html>";
    static final String FORBIDDEN_PAGE = "<html><body><h1>403 Forbidden</h1><p>You do not have access to this area.</p></body></html>";
    static final String SPA = "<!doctype html><html><head><title>App</title><script src=/static/app.js></script></head>"
            + "<body><div id=root data-route=\"%s\">Loading the application, please wait</div><noscript>Enable JavaScript</noscript></body></html>";

    static Probe p(String path, int status, String body) {
        return new Probe(path, status, body, "text/html", null);
    }

    static Probe nf(String path) {
        return p(path, 404, String.format(NOT_FOUND_PAGE, path));
    }

    static Oracle oracle(String dir, Probe... absent) {
        return new Oracle(dir, List.of(absent), p("/", 200, "<html><body><h1>Welcome to the shop</h1><p>Browse our products and offers.</p></body></html>"));
    }

    static boolean immutable(List<String> l) {
        try {
            l.add("x");
            return false;
        } catch (UnsupportedOperationException e) {
            return true; // expected: the snapshot cannot be changed by a worker
        }
    }

    public static void main(String[] args) {
        // ---- path helpers
        T.eq("normalize strips query and trailing slash", "/admin", Paths.normalize("/admin/?x=1"));
        T.eq("normalize keeps root", "/", Paths.normalize("/"));
        T.eq("normalize adds leading slash", "/a/b", Paths.normalize("a/b/"));
        T.eq("join", "/admin/users", Paths.join("/admin/", "/users"));
        T.eq("join at root", "/users", Paths.join("/", "users"));
        T.eq("parent", "/admin/api", Paths.parent("/admin/api/users"));
        T.eq("parent of top level", "/", Paths.parent("/admin"));
        T.eq("name", "users", Paths.name("/admin/api/users/"));
        T.eq("segments", List.of("admin", "api"), Paths.segments("/admin/api/"));
        T.check("isUnder child", Paths.isUnder("/admin/x", "/admin"));
        T.check("isUnder is not prefix-only", !Paths.isUnder("/administrator", "/admin"));

        // ---- word list parsing
        List<String> words = Paths.parseWords("# comment\n\n/users\nusers\napi/v1/\n../etc\n./x\nhas space\nhttp://x/y\na?b=1\nok-word\n");
        T.eq("words parsed, deduplicated, tricks dropped", List.of("users", "api/v1", "ok-word"), words);
        T.check("built-in list has no duplicates", new HashSet<>(Wordlist.BUILTIN).size() == Wordlist.BUILTIN.size());
        T.check("built-in list survives its own parser", Paths.parseWords(String.join("\n", Wordlist.BUILTIN)).size() == Wordlist.BUILTIN.size());

        // ---- the classic case: absent -> 404 page, protected -> 403, served -> 200
        Oracle admin = oracle("/admin", nf("/admin/fmaaaa1111"), nf("/admin/fmbbbb2222"), nf("/admin/fmcccc3333"));
        Probe block = p("/admin", 403, FORBIDDEN_PAGE);
        T.check("absent baseline consistent (path echo ignored)", admin.consistent);
        T.check("not a catch-all", !admin.catchAll());
        Verdict dash = admin.classify(p("/admin/dashboard", 403, FORBIDDEN_PAGE), block);
        T.eq("403 child is EXISTS-PROTECTED", Kind.EXISTS_PROTECTED, dash.kind());
        T.eq("status differs from absent -> CERTAIN", Verdict.Confidence.CERTAIN, dash.confidence());
        T.eq("404 child like the siblings is NOT-FOUND", Kind.NOT_FOUND, admin.classify(nf("/admin/nonexistent"), block).kind());
        Verdict users = admin.classify(new Probe("/admin/api/users", 200, "{\"users\":[{\"id\":1,\"name\":\"alice\",\"role\":\"admin\"}]}", "application/json", null), block);
        T.eq("200 data child is PUBLIC", Kind.PUBLIC, users.kind());
        T.eq("redirect to login is EXISTS-PROTECTED", Kind.EXISTS_PROTECTED,
                admin.classify(new Probe("/admin/x", 302, "", null, "/login?next=/admin/x"), block).kind());
        T.eq("directory redirect is EXISTS", Kind.EXISTS_OTHER,
                admin.classify(new Probe("/admin/files", 301, "", null, "/admin/files/"), block).kind());
        T.eq("405 is EXISTS", Kind.EXISTS_OTHER, admin.classify(p("/admin/upload", 405, "Method Not Allowed"), block).kind());
        T.eq("no response is UNDETERMINED", Kind.UNDETERMINED, admin.classify(Probe.none("/admin/x"), block).kind());

        // ---- a 200 access-denied page is protection, not exposure
        T.eq("200 access-denied page is EXISTS-PROTECTED", Kind.EXISTS_PROTECTED,
                admin.classify(p("/admin/export", 200, "<html><body><h1>Access denied</h1><p>You are not authorized to export.</p></body></html>"), block).kind());
        T.check("softDeny needs a denial phrase", !Oracle.softDeny(p("/x", 200, "<p>hello</p>"), block));

        // ---- catch-all / SPA: every path answers the same 200 shell -> SOFT-404, never "exists"
        Oracle app = oracle("/app", p("/app/fmaaaa1111", 200, String.format(SPA, "/app/fmaaaa1111")),
                p("/app/fmbbbb2222", 200, String.format(SPA, "/app/fmbbbb2222")), p("/app/fmcccc3333", 200, String.format(SPA, "/app/fmcccc3333")));
        T.check("SPA area is a catch-all", app.catchAll());
        Verdict shell = app.classify(p("/app/dashboard", 200, String.format(SPA, "/app/dashboard")), p("/app", 403, FORBIDDEN_PAGE));
        T.eq("SPA shell child is SOFT-404", Kind.SOFT_404, shell.kind());
        T.check("SOFT-404 does not count as existing", !shell.kind().exists);
        T.eq("real JSON inside a catch-all area is PUBLIC", Kind.PUBLIC,
                app.classify(new Probe("/app/api/users", 200, "{\"users\":[{\"id\":1,\"email\":\"a@example.com\",\"token\":\"x\"}],\"total\":1}", "application/json", null), null).kind());
        T.eq("same page as the public home page is SOFT-404", Kind.SOFT_404,
                admin.classify(p("/admin/home", 200, "<html><body><h1>Welcome to the shop</h1><p>Browse our products and offers.</p></body></html>"), block).kind());

        // ---- blanket 403: absent siblings are also 403 -> cannot tell, so do not claim existence
        Oracle vault = oracle("/vault", p("/vault/fma1", 403, FORBIDDEN_PAGE), p("/vault/fmb2", 403, FORBIDDEN_PAGE), p("/vault/fmc3", 403, FORBIDDEN_PAGE));
        T.check("blanket block detected", vault.blanketBlock());
        T.eq("403 like the siblings is UNDETERMINED", Kind.UNDETERMINED, vault.classify(p("/vault/keys", 403, FORBIDDEN_PAGE), null).kind());
        Verdict diff = vault.classify(p("/vault/keys", 403, "<html><body>Key store locked. Contact the security team for a key ceremony.</body></html>"), null);
        T.eq("403 with a different page than the siblings still EXISTS", Kind.EXISTS_PROTECTED, diff.kind());
        T.eq("same status, different body -> FIRM", Verdict.Confidence.FIRM, diff.confidence());

        // ---- inconsistent baseline lowers confidence
        Oracle noisy = oracle("/n", nf("/n/fma1"), p("/n/fmb2", 500, "Internal error trace 1"), nf("/n/fmc3"));
        T.check("inconsistent baseline detected", !noisy.consistent);
        T.eq("inconsistent baseline -> TENTATIVE", Verdict.Confidence.TENTATIVE, noisy.classify(p("/n/x", 403, FORBIDDEN_PAGE), null).confidence());
        T.eq("no baseline: status only, tentative", Verdict.Confidence.TENTATIVE,
                new Oracle("/z", List.of(), null).classify(p("/z/x", 403, ""), null).confidence());

        // ---- same(): redirects compared by shape with the name removed
        T.check("redirects to login with the name echoed are the same",
                Oracle.same(new Probe("/a/fm1", 302, "", null, "/login?next=/a/fm1"), new Probe("/a/x", 302, "", null, "/login?next=/a/x")));
        T.check("different status never the same", !Oracle.same(nf("/a/b"), p("/a/b", 403, String.format(NOT_FOUND_PAGE, "/a/b"))));

        // ---- expected-public rules
        T.check("login page is expected public", Paths.expectedPublic("/admin/login", "") != null);
        T.check("password form is expected public", Paths.expectedPublic("/admin/x", "<form><input type=\"password\" name=p></form>") != null);
        T.check("static asset is expected public", Paths.expectedPublic("/admin/app.css", "body{}") != null);
        T.check("JSON data is not expected public", Paths.expectedPublic("/admin/api/users", "{\"users\":[]}") == null);
        T.check("login location recognised", Paths.isLoginLocation("https://sso.example/oauth/authorize?redirect_uri=x"));
        T.check("directory redirect is not a login", !Paths.isLoginLocation("/admin/files/"));

        // ---- alternate routes
        List<String> alts = Paths.alternates("/admin", "/admin/settings");
        T.check("API under UI path", alts.contains("/admin/api/settings"));
        T.check("UI path under API prefix", alts.contains("/api/admin/settings"));
        T.check("bare API route", alts.contains("/api/settings"));
        T.check("child itself is not an alternate", !alts.contains("/admin/settings"));
        T.eq("API child maps back to API-prefixed routes", List.of("/api/admin/users", "/api/users"), Paths.alternates("/admin", "/admin/api/users"));
        T.eq("base alternates", List.of("/api/admin", "/api/v1/admin"), Paths.alternates("/admin", "/admin"));
        T.check("no alternates for 'api' itself", Paths.alternates("/admin", "/admin/api").isEmpty());
        T.check("no alternates outside the area", Paths.alternates("/admin", "/other/x").isEmpty());
        T.check("no alternates when the base is already an API", Paths.alternates("/api/admin", "/api/admin/x").isEmpty());
        T.check("alternates never contain dot segments", alts.stream().noneMatch(a -> a.contains("..") || a.contains("%")));

        // ---- Kind labels
        T.eq("label round trip", Kind.EXISTS_PROTECTED, Kind.fromLabel("EXISTS-PROTECTED"));
        T.check("unknown label", Kind.fromLabel("nope") == null);
        T.check("NOT-FOUND does not exist", !Kind.NOT_FOUND.exists && !Kind.UNDETERMINED.exists);

        // ---- area tree
        AreaTree tree = new AreaTree();
        tree.put("http://h:1", "/admin", "EXISTS-PROTECTED", 403, false);
        tree.put("http://h:1", "/admin/api/users", "PUBLIC", 200, true);
        tree.put("http://h:1", "/admin/api/users", "PUBLIC", 200, false);   // a later non-finding never hides a finding
        tree.put("http://h:1", "/admin/dashboard", "EXISTS-PROTECTED", 403, false);
        List<String> lines = tree.lines();
        T.eq("tree: origin + 3 paths", 4, lines.size());
        T.eq("tree origin first", "http://h:1", lines.get(0));
        T.check("tree keeps the finding flag", lines.stream().anyMatch(l -> l.contains("/admin/api/users") && l.contains("UNPROTECTED")));
        T.check("tree sorted by path", lines.get(1).contains("/admin [") && lines.get(2).contains("/admin/api/users"));

        // ---- tree is bounded (large projects)
        AreaTree big = new AreaTree();
        boolean allAdded = true;
        for (int i = 0; i < AreaTree.MAX_ENTRIES; i++) allAdded &= big.put("http://h:1", "/p" + i, "PUBLIC", 200, false);
        T.check("tree accepts up to the cap", allAdded && big.size() == AreaTree.MAX_ENTRIES);
        T.check("tree refuses a new path beyond the cap", !big.put("http://h:1", "/overflow", "PUBLIC", 200, false));
        T.check("tree still updates a known path at the cap", big.put("http://h:1", "/p1", "PUBLIC", 200, true)
                && big.size() == AreaTree.MAX_ENTRIES);
        big.clear();
        T.eq("tree clear", 0, big.size());

        // ---- word-list validation (shown at save time)
        String wordText = "# comment\n\nusers\n../etc/passwd\nadmin..;/x\n%2e/admin\nhttp://evil/x\na b\nok/./x\n";
        T.eq("parseWords keeps only plain paths", List.of("users"), Paths.parseWords(wordText));
        List<String> rejected = Paths.rejectedWords(wordText);
        T.eq("rejectedWords lists every skipped line", 6, rejected.size());
        T.check("rejected: dot segment named", rejected.contains("../etc/passwd (dot segment)"));
        T.check("rejected: path parameter named", rejected.contains("admin..;/x (path parameter)"));
        T.check("rejected: encoding named", rejected.contains("%2e/admin (encoded characters)"));
        T.check("rejected: URL named", rejected.contains("http://evil/x (a URL, not a path)"));
        T.check("rejected: comments and blank lines are not problems", rejected.stream().noneMatch(r -> r.startsWith("#")));
        T.check("rejectedWords of null", Paths.rejectedWords(null).isEmpty());

        // ---- settings snapshot and the problems it reports
        ForbiddenMapperExtension.Settings ok = ForbiddenMapperExtension.Settings.of(true, "users\nreports\n", true, true,
                true, true, 0, 800, 1, false, 200);
        T.check("settings: built-in + custom words, no duplicates", ok.words().size() == Wordlist.BUILTIN.size()
                && ok.words().contains("users"));
        T.check("settings: no problems", ForbiddenMapperExtension.problems(ok).isEmpty());
        ForbiddenMapperExtension.Settings bad = ForbiddenMapperExtension.Settings.of(false, "../x\n", true, true, true,
                true, 0, 800, 1, false, 200);
        List<String> probs = ForbiddenMapperExtension.problems(bad);
        T.eq("settings: two problems (skipped word + empty list)", 2, probs.size());
        T.check("settings: skipped word reported", probs.get(0).startsWith("1 custom word(s) will be skipped: ../x"));
        T.check("settings: empty list reported", probs.get(1).startsWith("No words to map"));
        T.check("settings: immutable word list", immutable(ok.words()));
        ForbiddenMapperExtension.Settings d = ForbiddenMapperExtension.Settings.defaults();
        T.check("settings: active scan check is opt-in", !d.scan() && d.scanMax() > 0 && d.scanMax() <= 1000);

        // ---- descriptive name, no bypass vocabulary
        T.eq("descriptive name", "ForbiddenMapper – 401/403 Access Control Mapper", ForbiddenMapperExtension.NAME);
        T.eq("tab keeps the short name", "ForbiddenMapper", ForbiddenMapperExtension.TAB);
        T.check("name does not read like a bypass tool", !ForbiddenMapperExtension.NAME.toLowerCase().contains("bypass"));
        T.check("built-in words carry no bypass tricks", Wordlist.BUILTIN.stream().noneMatch(w -> w.contains(";")
                || w.contains("%") || w.contains("..") || w.contains("//")));

        T.done();
    }
}

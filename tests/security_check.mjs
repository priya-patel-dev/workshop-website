// Local static & unit security regression checks for start.here (zero external deps).
// Run with: node tests/security_check.mjs
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";

const ROOT = path.resolve(import.meta.dirname, "..");
const read = (p) => fs.readFileSync(path.join(ROOT, p), "utf8");

const indexHtml = read("index.html");
const adminHtml = read("admin.html");
const tplHtml = read("supabase-ready/index.html");
const schemaSql = read("supabase-ready/schema.sql");
const hardenSql = read("supabase-ready/security_hardening.sql");
const vercelJson = JSON.parse(read("vercel.json"));
const headersTxt = read("_headers");
const readmeMd = read("README.md");

let passed = 0;
function check(name, fn) {
  fn();
  passed++;
  console.log(`PASS: ${name}`);
}

function extractInlineScript(html, file) {
  const m = [...html.matchAll(/<script(?:\s+[^>]*)?>([\s\S]*?)<\/script>/gi)].filter((x) => !x[0].includes("src="));
  assert.ok(m.length > 0, `No inline <script> found in ${file}`);
  return m[m.length - 1][1];
}

// 1. JavaScript syntax validity for all HTML files
for (const [file, html] of [["index.html", indexHtml], ["admin.html", adminHtml], ["supabase-ready/index.html", tplHtml]]) {
  check(`${file} inline JS parses cleanly`, () => {
    const code = extractInlineScript(html, file);
    new vm.Script(code, { filename: file });
  });
}

// 2. Unit-test safeUrl / safeWaUrl / safeDecode logic extracted from admin.html & index.html
check("safeUrl blocks javascript:, data:, vbscript:, malformed URLs", () => {
  const m = indexHtml.match(/function safeUrl\(raw\)\{[\s\S]*?\n\}/);
  assert.ok(m, "safeUrl not found in index.html");
  const ctx = vm.createContext({ URL });
  vm.runInContext(m[0], ctx);
  assert.equal(ctx.safeUrl("https://meet.google.com/abc-defg-hij"), "https://meet.google.com/abc-defg-hij");
  assert.equal(ctx.safeUrl("http://localhost:8000/test"), "http://localhost:8000/test");
  assert.equal(ctx.safeUrl("javascript:alert(1)"), "");
  assert.equal(ctx.safeUrl("JAVASCRIPT:alert(1)"), "");
  assert.equal(ctx.safeUrl("data:text/html,<script>alert(1)</script>"), "");
  assert.equal(ctx.safeUrl("vbscript:msgbox(1)"), "");
  assert.equal(ctx.safeUrl("//evil.example/x"), "");
  assert.equal(ctx.safeUrl(""), "");
  assert.equal(ctx.safeUrl(null), "");
});

check("safeWaUrl strips non-digits and rejects invalid lengths", () => {
  const m = adminHtml.match(/function safeWaUrl\(phone\)\{[\s\S]*?\n\}/);
  assert.ok(m, "safeWaUrl not found in admin.html");
  const ctx = vm.createContext({});
  vm.runInContext(m[0], ctx);
  assert.equal(ctx.safeWaUrl("9876543210"), "https://wa.me/919876543210");
  assert.equal(ctx.safeWaUrl("+91 98765-43210"), "https://wa.me/919876543210");
  assert.equal(ctx.safeWaUrl("9876543210?text=http://evil"), "https://wa.me/919876543210");
  assert.equal(ctx.safeWaUrl("123"), "");
  assert.equal(ctx.safeWaUrl(""), "");
});

check("safeDecode handles malformed percent-encoding without throwing", () => {
  const m = indexHtml.match(/function safeDecode\(raw\)\{[\s\S]*?\n\}/);
  assert.ok(m, "safeDecode not found in index.html");
  const ctx = vm.createContext({});
  vm.runInContext(m[0], ctx);
  assert.equal(ctx.safeDecode("Invalid+login+credentials"), "Invalid login credentials");
  assert.equal(ctx.safeDecode("%E0%A4%A"), "Authentication error. Please try again.");
});

// 3. No hardcoded credentials or service_role keys in working tree
check("No hardcoded admin password or service_role key in working tree", () => {
  for (const [file, content] of [["index.html", indexHtml], ["admin.html", adminHtml], ["supabase-ready/index.html", tplHtml], ["README.md", readmeMd], ["config.js", read("config.js")], ["supabase-ready/config.js", read("supabase-ready/config.js")]]) {
    assert.ok(!content.includes("StartHere@2026"), `Hardcoded password found in ${file}`);
    assert.ok(!/service_role/i.test(file === "supabase-ready/config.js" ? "" : content), `service_role mention found in ${file}`);
  }
  const cfg = read("config.js");
  const tok = cfg.match(/eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/);
  assert.ok(tok, "JWT missing in config.js");
  const payload = JSON.parse(Buffer.from(tok[0].split(".")[1], "base64url").toString("utf8"));
  assert.equal(payload.role, "anon", "config.js JWT must have role=anon");
});

// 4. SRI & PKCE enforced across all HTML entry points
check("All HTML files pin supabase-js with SRI integrity & crossorigin", () => {
  const expected = 'integrity="sha384-TcHRA3zBbn+Lexh5n+Oil4guNPOS3rjNDpGRAN46u/s/mB2IZ50ceC6TYDU2yvgK" crossorigin="anonymous"';
  assert.ok(indexHtml.includes(expected), "index.html missing SRI");
  assert.ok(adminHtml.includes(expected), "admin.html missing SRI");
  assert.ok(tplHtml.includes(expected), "supabase-ready/index.html missing SRI");
});

check("All HTML files enable PKCE flow and remove manual setSession()", () => {
  for (const [file, html] of [["index.html", indexHtml], ["admin.html", adminHtml], ["supabase-ready/index.html", tplHtml]]) {
    assert.ok(html.includes('flowType: "pkce"'), `${file} missing PKCE flow`);
    assert.ok(!html.includes(".setSession("), `${file} still calls manual setSession()`);
  }
});

// 5. External links enforce rel="noopener noreferrer" & no innerHTML remains
check("All target=_blank links include rel='noopener noreferrer'", () => {
  for (const [file, html] of [["index.html", indexHtml], ["admin.html", adminHtml], ["supabase-ready/index.html", tplHtml]]) {
    const matches = html.match(/target:"_blank"[^}]*}|target="_blank"[^>]*>/g) || [];
    for (const m of matches) {
      assert.ok(m.includes("noopener noreferrer"), `${file} has unsafe target=_blank: ${m}`);
    }
  }
});

check("No innerHTML/outerHTML/document.write/eval in any HTML file", () => {
  for (const [file, html] of [["index.html", indexHtml], ["admin.html", adminHtml], ["supabase-ready/index.html", tplHtml]]) {
    assert.ok(!/\.innerHTML\s*=|\.outerHTML\s*=|document\.write\(|(?<![\w.])eval\(|new Function\(/.test(html), `${file} contains unsafe DOM/eval sink`);
  }
});

// 6. Legacy fallback & magic-marker regression checks
check("admin.html removed legacy direct profiles.update({role}) fallback and literal <b> bug", () => {
  assert.ok(!adminHtml.includes('.update({ role:"admin" })'), "Legacy admin promotion fallback still present");
  assert.ok(!adminHtml.includes('.update({ role:"student" })'), "Legacy admin demotion fallback still present");
  assert.ok(!adminHtml.includes('"Account: <b>"'), "Literal <b> string bug still present");
});

check("No [COMPLETED] magic string writes remain in frontends", () => {
  assert.ok(!indexHtml.includes('clean + "\\n[COMPLETED]"'), "index.html still writes [COMPLETED]");
  assert.ok(!adminHtml.includes('[COMPLETED]" : "[COMPLETED]"'), "admin.html still writes [COMPLETED]");
});

// 7. Database SQL hardening assertions
for (const [file, sql] of [["supabase-ready/schema.sql", schemaSql], ["supabase-ready/security_hardening.sql", hardenSql]]) {
  check(`${file} revokes SECURITY DEFINER execute from public/anon and hardens RLS/constraints`, () => {
    for (const fn of ["is_admin()", "handle_new_user()", "set_user_role(uuid, text)", "is_enrolled(uuid)", "can_enroll(uuid)", "competition_open(uuid)", "admin_stats()"]) {
      assert.ok(sql.includes(`revoke execute on function public.${fn} from public, anon`), `${file} missing revoke for ${fn}`);
    }
    assert.ok(!sql.includes('create policy "mark own progress"'), `${file} still allows student session_progress inserts`);
    assert.ok(!sql.includes('create policy "unmark own progress"'), `${file} still allows student session_progress deletes`);
    assert.ok(sql.includes("public.can_enroll(workshop_id)"), `${file} missing sequential can_enroll check`);
    assert.ok(sql.includes("is_completed boolean not null default false"), `${file} missing sessions.is_completed column`);
    assert.ok(sql.includes("enforce_submission_integrity"), `${file} missing submission integrity trigger`);
    assert.ok(sql.includes("enforce_doubt_integrity"), `${file} missing doubt integrity trigger`);
    assert.ok(sql.includes("^https?://"), `${file} missing URL scheme check`);
    assert.ok(sql.includes("events_type_allowlist") || sql.includes("type in ('login'"), `${file} missing events.type allowlist`);
    assert.ok(sql.includes("if not found then"), `${file} missing IF NOT FOUND check in set_user_role`);
  });
}

// 8. Hosting security headers present
check("vercel.json and _headers define CSP, X-Frame-Options, nosniff, Referrer-Policy, HSTS", () => {
  const hdrs = Object.fromEntries(vercelJson.headers[0].headers.map((x) => [x.key, x.value]));
  for (const k of ["Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy", "Strict-Transport-Security"]) {
    assert.ok(hdrs[k], `vercel.json missing ${k}`);
    assert.ok(headersTxt.includes(k), `_headers missing ${k}`);
  }
  assert.ok(hdrs["Content-Security-Policy"].includes("frame-ancestors 'none'"));
  assert.equal(hdrs["X-Frame-Options"], "DENY");
});

// 9. New feature security checks (enable_all_features.sql, CSV formula escaping, Doubts/Notes/Challenge enabled)
check("enable_all_features.sql has balanced $$ quotes, RLS, trigger, URL checks, and reload schema", () => {
  const featSql = read("supabase-ready/enable_all_features.sql");
  const dq = (featSql.match(/\$\$/g) || []).length;
  assert.ok(dq > 0 && dq % 2 === 0, `Unbalanced $$ in enable_all_features.sql: ${dq}`);
  assert.ok(featSql.includes("enable row level security"), "doubts missing RLS");
  assert.ok(featSql.includes("enforce_doubt_integrity"), "doubts missing integrity trigger");
  assert.ok(featSql.includes("revoke execute on function public.enforce_doubt_integrity() from public, anon, authenticated"), "trigger revoke missing");
  assert.ok(featSql.includes("notify pgrst, 'reload schema'"), "missing schema reload");
  assert.ok(featSql.includes("^https?://"), "missing URL scheme check");
});

check("All workshop features enabled & CSV export neutralizes formula injection", () => {
  assert.ok(!indexHtml.includes('sub:"(Soon)"'), "index.html still has (Soon) tab labels");
  assert.ok(indexHtml.includes("Ask a Doubt for Session"), "Doubts form not enabled in index.html");
  assert.ok(indexHtml.includes("Official Session Notes & Handouts"), "Official study notes not enabled in index.html");
  assert.ok(adminHtml.includes("function tabSubmissions("), "admin.html missing Submissions tab");
  assert.ok(adminHtml.includes("function tabDoubts("), "admin.html missing Doubts tab");
  assert.ok(adminHtml.includes("sm-notes"), "admin.html session modal missing study_notes field");
  const m = adminHtml.match(/function csvCell\(val\)\{[\s\S]*?\n\}/);
  assert.ok(m, "csvCell helper not found in admin.html");
  const ctx = vm.createContext({});
  vm.runInContext(m[0], ctx);
  assert.equal(ctx.csvCell("=SUM(A1:A2)"), `"'=SUM(A1:A2)"`);
  assert.equal(ctx.csvCell("+cmd|' /C calc'!A0"), `"'+cmd|' /C calc'!A0"`);
  assert.equal(ctx.csvCell('normal "quoted"'), `"normal ""quoted"""`);
});

console.log(`\nALL ${passed} SECURITY REGRESSION CHECKS PASSED.`);

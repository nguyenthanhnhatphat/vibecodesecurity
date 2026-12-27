from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from vibecodesecurity.baseline import filter_findings, load_baseline, save_baseline
from vibecodesecurity.cli import run_scan
from vibecodesecurity.reporters import render_sarif


class TestVibecodingPromax(unittest.TestCase):
    def test_benchmark_recall_and_safe_decoys(self) -> None:
        """Verify true positives are caught and safe decoys do not trigger HIGH/CRITICAL false positives."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "routes").mkdir()
            (root / "app" / "Http").mkdir(parents=True)
            (root / "src").mkdir()
            (root / "composer.json").write_text('{"require":{"laravel/framework":"^12.0"}}', encoding="utf-8")

            # Vulnerable: route parity
            (root / "routes" / "web.php").write_text(
                """<?php
Route::middleware('auth')->group(function () {
    Route::post('/orders/{order}/parcel', [ShopController::class, 'parcel']);
    Route::post('/orders/{order}/cancel', [ShopController::class, 'cancel'])->middleware('right:cancel');
});
""",
                encoding="utf-8",
            )

            # Vulnerable: empty-secret HMAC + L1 SQLi + safe decoys
            (root / "app" / "Http" / "Vulnerable.php").write_text(
                """<?php
$ok = hash_equals(hash_hmac('sha256', $a, (string) config('services.x.secret')), $b);
$q = DB::raw("SELECT * FROM users WHERE name = '{$request->input('q')}'");
$workspace_id = 1;
// Safe decoys:
class Desk {
    public static function system(int $id): self { return new self(); }
}
$safe_hmac_secret = (string) config('services.y.secret');
$ok2 = $safe_hmac_secret !== '' && hash_equals(hash_hmac('sha256', $a, $safe_hmac_secret), $b);
$internal = 'count';
$safe_raw = DB::raw("sum({$internal})");
$ignored = shell_exec($cmd); // vibecodesecurity-ignore
""",
                encoding="utf-8",
            )

            # Vulnerable: JS template SQLi with L1 taint + secret + safe CORS
            (root / "src" / "api.ts").write_text(
                """const q = req.query.search;
db.query(`SELECT * FROM products WHERE name = '${q}'`);
const stripe = 'sk_live_' + '0123456789abcdefghij123456'; // not contiguous
const real_aws = 'AKIA1234567890ABCDEF';
""",
                encoding="utf-8",
            )

            # Vulnerable: env template insecure cookie flag
            (root / ".env.example").write_text("SESSION_SECURE_COOKIE=false\n", encoding="utf-8")

            res = run_scan(root, run_sca=False, write_context_draft=True)
            by_rule_sev = {(f.rule_id, f.severity) for f in res.findings}

            # True positives caught
            self.assertIn(("AUTHZ-PATH-PARITY", "MEDIUM"), by_rule_sev)
            self.assertIn(("BROKEN-ACCESS-CONTROL", "LOW"), by_rule_sev)
            self.assertIn(("SQL-INJECTION", "HIGH"), by_rule_sev)
            self.assertIn(("HARDCODED-SECRET", "CRITICAL"), by_rule_sev)
            self.assertIn(("AUTH-SESSION-LIFECYCLE", "LOW"), by_rule_sev)

            # Safe decoys NOT flagged as HIGH/CRITICAL
            cmd_findings = [f for f in res.findings if f.rule_id == "COMMAND-INJECTION"]
            self.assertEqual(cmd_findings, [], "Declaration `function system()` and `vibecodesecurity-ignore` must not alert")

            internal_sql = [f for f in res.findings if f.rule_id == "SQL-INJECTION" and "internal" in f.snippet]
            self.assertTrue(all(f.severity == "INFO" for f in internal_sql))

            # Stack & rule auto-skip
            self.assertTrue(res.has_multi_tenant)
            self.assertFalse(res.has_ai_mcp)
            self.assertIn("LLM-PROMPT-INJECTION", res.rules_skipped)
            self.assertTrue((root / ".vibecodesecurity" / "context.draft.md").exists())

            # SARIF v2.1.0 output valid
            sarif = json.loads(render_sarif(res))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(len(sarif["runs"][0]["results"]), len(res.findings))

            # Baseline suppresses all current findings
            bl_file = root / "baseline.json"
            save_baseline(bl_file, res.findings)
            kept, suppressed = filter_findings(res.findings, load_baseline(bl_file))
            self.assertEqual(len(kept), 0)
            self.assertEqual(suppressed, len(res.findings))

    def test_git_diff_scope_and_unborn_head(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", "-b", "main", str(root)], check=True, capture_output=True)
            (root / "clean.php").write_text("<?php echo 'ok';\n", encoding="utf-8")
            (root / "new_bad.php").write_text("<?php $k = 'AKIA1234567890ABCDEF';\n", encoding="utf-8")

            res = run_scan(root, run_sca=False, write_context_draft=False, scope="diff")
            self.assertEqual(res.git_commit, "unborn")
            self.assertEqual(res.files_scanned, 2)
            self.assertTrue(any(f.rule_id == "HARDCODED-SECRET" for f in res.findings))

    def test_inline_ignore_previous_line(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.php").write_text(
                "<?php\n// vibecodesecurity-ignore\n$x = shell_exec($cmd);\n",
                encoding="utf-8",
            )
            res = run_scan(root, run_sca=False, write_context_draft=False)
            self.assertEqual([f for f in res.findings if f.rule_id == "COMMAND-INJECTION"], [])

    def test_ai_mcp_and_tenant_cross_path_detectors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "app" / "Jobs").mkdir(parents=True)
            (root / "app" / "Models").mkdir(parents=True)
            (root / "app" / "Models" / "Order.php").write_text(
                "<?php\n$tenant_id = 1;\n$all = Order::withoutGlobalScope('tenant')->get();\n",
                encoding="utf-8",
            )
            (root / "app" / "Jobs" / "NightlyReport.php").write_text(
                "<?php\n$rows = DB::table('orders')->get();\n",
                encoding="utf-8",
            )
            (root / "src" / "mcp_server.ts").write_text(
                """import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
const server = new McpServer({ name: 'demo', version: '1.0.0' });
server.tool('approve_payment', {
    amount: z.number(),
    confirmed: z.boolean(),
}, async (args) => {
    const messages = [{ role: 'system', content: `Review note: ${args.note}` }];
    return messages;
});
""",
                encoding="utf-8",
            )

            res = run_scan(root, run_sca=False, write_context_draft=False)
            rule_ids = {f.rule_id for f in res.findings}
            self.assertTrue(res.has_ai_mcp)
            self.assertTrue(res.has_multi_tenant)
            self.assertIn("EXCESSIVE-AGENCY", rule_ids)
            self.assertIn("LLM-PROMPT-INJECTION", rule_ids)
            self.assertIn("TENANT-ISOLATION", rule_ids)
            # Ensure both withoutGlobalScope (HIGH) and NightlyReport (MEDIUM) were caught
            tenant_sevs = {f.severity for f in res.findings if f.rule_id == "TENANT-ISOLATION"}
            self.assertIn("HIGH", tenant_sevs)
            self.assertIn("MEDIUM", tenant_sevs)

    def test_code_quality_and_bug_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "buggy.py").write_text(
                "try:\n    do_work()\nexcept Exception:\n    pass\n"
                "def f():\n    try:\n        x()\n    except:\n        return None\n"
                "breakpoint()\n",
                encoding="utf-8",
            )
            (root / "src" / "buggy.ts").write_text(
                "try { save(); } catch (e) {}\ndebugger;\nconst api = 'http://localhost:3000/api';\n",
                encoding="utf-8",
            )
            res = run_scan(root, run_sca=False, write_context_draft=False)
            rule_ids = {f.rule_id for f in res.findings}
            self.assertIn("BUG-EMPTY-CATCH", rule_ids)
            self.assertIn("BUG-BARE-EXCEPT", rule_ids)
            self.assertIn("BUG-DEBUG-ARTIFACT", rule_ids)
            self.assertIn("BUG-LOCALHOST-HARDCODED", rule_ids)

    def test_mobile_source_and_apk_ipa_archive_scanning(self) -> None:
        import zipfile

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1. Synthetic Android .apk
            apk = root / "app-release.apk"
            with zipfile.ZipFile(apk, "w") as zf:
                zf.writestr("AndroidManifest.xml", '<application android:debuggable="true" android:usesCleartextTraffic="true" />')
                zf.writestr("assets/.env", "API_KEY=AKIA1234567890ABCDEF\n")
                zf.writestr("assets/release.keystore", "fake-keystore-bytes")

            apk_res = run_scan(apk, run_sca=False, write_context_draft=False)
            apk_rules = {f.rule_id for f in apk_res.findings}
            self.assertEqual(apk_res.verdict, "FAIL")
            self.assertIn("MOBILE-DEBUGGABLE", apk_rules)
            self.assertIn("MOBILE-CLEARTEXT-TRAFFIC", apk_rules)
            self.assertIn("MOBILE-SENSITIVE-FILE-BUNDLED", apk_rules)
            self.assertIn("HARDCODED-SECRET", apk_rules)

            # 2. Synthetic iOS .ipa
            ipa = root / "MyApp.ipa"
            with zipfile.ZipFile(ipa, "w") as zf:
                zf.writestr(
                    "Payload/MyApp.app/Info.plist",
                    "<dict><key>NSAllowsArbitraryLoads</key><true/></dict>",
                )
                zf.writestr("Payload/MyApp.app/cert.p12", "fake-p12")

            ipa_res = run_scan(ipa, run_sca=False, write_context_draft=False)
            ipa_rules = {f.rule_id for f in ipa_res.findings}
            self.assertEqual(ipa_res.verdict, "FAIL")
            self.assertIn("MOBILE-IOS-ATS-DISABLED", ipa_rules)
            self.assertIn("MOBILE-SENSITIVE-FILE-BUNDLED", ipa_rules)

            # 3. Mobile source files (Flutter SharedPreferences + Android XML)
            src = root / "mobile_src"
            src.mkdir()
            (src / "auth.dart").write_text(
                "final prefs = SharedPreferences.getInstance(); prefs.setString('access_token', tok);\n",
                encoding="utf-8",
            )
            src_res = run_scan(src, run_sca=False, write_context_draft=False)
            self.assertIn("MOBILE-INSECURE-STORAGE", {f.rule_id for f in src_res.findings})


if __name__ == "__main__":
    unittest.main()

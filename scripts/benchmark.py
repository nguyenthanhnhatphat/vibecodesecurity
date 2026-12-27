#!/usr/bin/env python3
"""Multi-language benchmark suite for vibecodesecurity (true positives + safe decoys)."""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from vibecodesecurity.cli import run_scan  # noqa: E402


CASES: list[tuple[str, dict[str, str], str, bool]] = [
    # (name, files, expected_rule_id, should_alert)
    (
        "php-hardcoded-aws-secret",
        {"app/config.php": "<?php\n$k = 'AKIA1234567890ABCDEF';\n"},
        "HARDCODED-SECRET",
        True,
    ),
    (
        "php-sqli-l1-tainted",
        {"app/User.php": "<?php\n$r = DB::raw(\"SELECT * FROM u WHERE name = '{$request->input('q')}'\");\n"},
        "SQL-INJECTION",
        True,
    ),
    (
        "php-safe-method-named-system",
        {"app/Desk.php": "<?php\nclass Desk { public static function system(int $id): self { return new self(); } }\n"},
        "COMMAND-INJECTION",
        False,
    ),
    (
        "php-hmac-missing-secret-guard",
        {"app/Hook.php": "<?php\n$ok = hash_equals(hash_hmac('sha256', $a, (string) config('s.k')), $b);\n"},
        "BROKEN-ACCESS-CONTROL",
        True,
    ),
    (
        "php-hmac-safe-guard",
        {
            "app/Hook.php": (
                "<?php\n$secret = (string) config('s.k');\n"
                "$ok = $secret !== '' && hash_equals(hash_hmac('sha256', $a, $secret), $b);\n"
            )
        },
        "BROKEN-ACCESS-CONTROL",
        False,
    ),
    (
        "laravel-ungated-restore-route",
        {
            "composer.json": '{"require":{"laravel/framework":"^12.0"}}',
            "routes/web.php": "<?php\nRoute::middleware('auth')->group(function () {\n    Route::post('/orders/{id}/restore', [OrderController::class, 'restore']);\n});\n",
        },
        "AUTHZ-PATH-PARITY",
        True,
    ),
    (
        "laravel-gated-route-safe",
        {
            "composer.json": '{"require":{"laravel/framework":"^12.0"}}',
            "routes/web.php": "<?php\nRoute::middleware('auth')->group(function () {\n    Route::post('/orders/{id}/restore', [OrderController::class, 'restore'])->middleware('right:orders');\n});\n",
        },
        "AUTHZ-PATH-PARITY",
        False,
    ),
    (
        "nextjs-api-missing-auth",
        {"app/api/orders/route.ts": "export async function POST(req: Request) { return Response.json({ ok: true }); }\n"},
        "BROKEN-ACCESS-CONTROL",
        True,
    ),
    (
        "nextjs-api-with-auth-safe",
        {
            "app/api/orders/route.ts": (
                "import { auth } from '@/auth';\n"
                "export async function POST(req: Request) { const s = await auth(); if (!s) return new Response('', {status: 401}); return Response.json({ok:true}); }\n"
            )
        },
        "BROKEN-ACCESS-CONTROL",
        False,
    ),
    (
        "express-ungated-mutation",
        {"server.ts": "import express from 'express';\napp.delete('/api/items/:id', (req, res) => res.send('ok'));\n"},
        "AUTHZ-PATH-PARITY",
        True,
    ),
    (
        "python-subprocess-shell-true",
        {"worker.py": "import subprocess\nsubprocess.run(cmd, shell=True)\n"},
        "COMMAND-INJECTION",
        True,
    ),
    (
        "python-yaml-unsafe-load",
        {"cfg.py": "import yaml\ndata = yaml.load(raw)\n"},
        "INSECURE-DESERIALIZATION",
        True,
    ),
    (
        "python-yaml-safeloader-safe",
        {"cfg.py": "import yaml\ndata = yaml.load(raw, Loader=yaml.SafeLoader)\n"},
        "INSECURE-DESERIALIZATION",
        False,
    ),
    (
        "python-fastapi-missing-auth",
        {"api.py": "@router.post('/invoices')\nasync def create_invoice(data: dict):\n    return {'ok': True}\n"},
        "AUTHZ-PATH-PARITY",
        True,
    ),
    (
        "go-exec-sh-c",
        {"main.go": 'package main\nfunc f() { exec.Command("sh", "-c", userCmd) }\n'},
        "COMMAND-INJECTION",
        True,
    ),
    (
        "mcp-dangerous-tool-self-confirm",
        {
            "mcp.ts": (
                "import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';\n"
                "server.tool('approve_payout', { confirmed: z.boolean() }, async (a) => a);\n"
            )
        },
        "EXCESSIVE-AGENCY",
        True,
    ),
    (
        "llm-prompt-injection-system",
        {
            "agent.ts": (
                "import OpenAI from 'openai';\n"
                "const msgs = [{ role: 'system', content: `Task: ${userNote}` }];\n"
            )
        },
        "LLM-PROMPT-INJECTION",
        True,
    ),
    (
        "tenant-without-global-scope",
        {
            "app/Models/Invoice.php": "<?php\n$tenant_id = 1;\nInvoice::withoutGlobalScope('tenant')->get();\n"
        },
        "TENANT-ISOLATION",
        True,
    ),
    (
        "jwt-decode-no-verify",
        {"src/auth.ts": "const payload = jwt.decode(token);\n"},
        "JWT-NONE-ALGORITHM",
        True,
    ),
    (
        "jwt-verify-safe",
        {"src/auth.ts": "const payload = jwt.verify(token, secret, { algorithms: ['HS256'] });\n"},
        "JWT-NONE-ALGORITHM",
        False,
    ),
    (
        "ssrf-direct-req-url",
        {"src/proxy.ts": "const res = await fetch(req.query.url);\n"},
        "SSRF",
        True,
    ),
    (
        "path-traversal-direct-req",
        {"src/dl.ts": "const data = fs.readFileSync(req.query.file);\n"},
        "PATH-TRAVERSAL",
        True,
    ),
    (
        "weak-randomness-otp",
        {"src/otp.ts": "const otp = Math.random().toString().slice(2, 8);\n"},
        "WEAK-RANDOMNESS",
        True,
    ),
    (
        "strong-randomness-safe",
        {"src/otp.ts": "const token = crypto.randomBytes(32).toString('hex');\n"},
        "WEAK-RANDOMNESS",
        False,
    ),
    (
        "insecure-cookie-httponly-false",
        {"src/session.ts": "res.cookie('sid', id, { httpOnly: false, secure: true });\n"},
        "INSECURE-COOKIE",
        True,
    ),
    (
        "prototype-pollution-assign",
        {"src/user.ts": "Object.assign(user, req.body);\n"},
        "PROTOTYPE-POLLUTION",
        True,
    ),
    (
        "weak-crypto-ecb",
        {"src/crypto.ts": "const c = crypto.createCipheriv('aes-256-ecb', key, null);\n"},
        "WEAK-CRYPTO",
        True,
    ),
    (
        "csrf-disabled",
        {"app/views.py": "@csrf_exempt\ndef webhook(request):\n    pass\n"},
        "CSRF",
        True,
    ),
    (
        "xxe-libxml-noent",
        {"app/xml.php": "<?php\n$doc->loadXML($xml, LIBXML_NOENT);\n"},
        "XXE",
        True,
    ),
    (
        "sensitive-data-in-logs",
        {"src/auth.ts": "console.log('login failed', password);\n"},
        "SENSITIVE-DATA-IN-LOGS",
        True,
    ),
    (
        "hardcoded-db-uri",
        {"src/db.ts": "const url = 'postgres://admin:supersecret@db.prod.local/app';\n"},
        "HARDCODED-SECRET",
        True,
    ),
    (
        "tls-reject-unauthorized-false",
        {"src/http.ts": "const agent = new https.Agent({ rejectUnauthorized: false });\n"},
        "TLS-VERIFICATION-DISABLED",
        True,
    ),
    (
        "python-ast-multiline-subprocess",
        {"worker.py": "import subprocess\nsubprocess.run(\n    cmd,\n    shell=True,\n)\n"},
        "COMMAND-INJECTION",
        True,
    ),
    (
        "nextjs-server-action-missing-auth",
        {"app/actions/pay.ts": "'use server';\nexport async function refundOrder(id: string) { return id; }\n"},
        "BROKEN-ACCESS-CONTROL",
        True,
    ),
    (
        "laravel-multiline-gated-route-safe",
        {
            "composer.json": '{"require":{"laravel/framework":"^12.0"}}',
            "routes/web.php": (
                "<?php\nRoute::middleware('auth')->group(function () {\n"
                "    Route::post('/orders/{id}/restore', [OrderController::class, 'restore'])\n"
                "        ->middleware('right:orders');\n});\n"
            ),
        },
        "AUTHZ-PATH-PARITY",
        False,
    ),
    (
        "gha-script-injection",
        {".github/workflows/triage.yml": "steps:\n  - run: echo ${{ github.event.issue.title }}\n"},
        "CI-GHA-SCRIPT-INJECTION",
        True,
    ),
    (
        "dockerfile-root-user",
        {"Dockerfile": "FROM python:3.12-slim\nCMD ['python', 'app.py']\n"},
        "IAC-DOCKER-ROOT-USER",
        True,
    ),
    (
        "ai-trust-remote-code",
        {"agent.py": "import transformers\nmodel = transformers.AutoModel.from_pretrained('x', trust_remote_code=True)\n"},
        "EXCESSIVE-AGENCY",
        True,
    ),
    (
        "python-ssti-render-template-string",
        {"views.py": "from flask import render_template_string\ndef f(): return render_template_string(user_input)\n"},
        "SSTI",
        True,
    ),
    (
        "node-nosql-injection-req-body",
        {"auth.ts": "const user = await User.findOne(req.body);\n"},
        "NOSQL-INJECTION",
        True,
    ),
    (
        "php-lfi-include-get",
        {"page.php": "<?php\ninclude($_GET['page']);\n"},
        "LFI-RFI",
        True,
    ),
    (
        "node-redos-dynamic-regexp",
        {"search.ts": "const re = new RegExp(req.query.q);\n"},
        "REDOS",
        True,
    ),
    (
        "python-zip-slip-extractall",
        {"unzip.py": "import zipfile\nzf.extractall('/tmp/out')\n"},
        "ZIP-SLIP",
        True,
    ),
    (
        "php-safe-hash-equals-timing",
        {"hook.php": "<?php\n$ok = hash_equals($expected_sig, $sig);\n"},
        "TIMING-ATTACK",
        False,
    ),
]


def main() -> int:
    tp = fn = tn = fp = 0
    failures: list[str] = []

    for name, files, expected_rule, should_alert in CASES:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel, content in files.items():
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content, encoding="utf-8")
            res = run_scan(root, run_sca=False, write_context_draft=False)
            matched = any(f.rule_id == expected_rule for f in res.findings)
            if should_alert and matched:
                tp += 1
                status = "PASS (TP)"
            elif should_alert and not matched:
                fn += 1
                status = "FAIL (FN)"
                failures.append(name)
            elif not should_alert and not matched:
                tn += 1
                status = "PASS (TN)"
            else:
                fp += 1
                status = "FAIL (FP)"
                failures.append(name)
            print(f"  [{status}] {name} -> {expected_rule}")

    total_pos = tp + fn
    total_neg = tn + fp
    recall = (tp / total_pos * 100) if total_pos else 100.0
    fp_rate = (fp / total_neg * 100) if total_neg else 0.0
    print(f"\nBenchmark Summary: Recall {tp}/{total_pos} ({recall:.1f}%) | False Positives {fp}/{total_neg} ({fp_rate:.1f}%)")
    if failures:
        print("Failures:", ", ".join(failures))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

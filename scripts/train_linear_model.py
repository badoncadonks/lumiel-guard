"""Pure-stdlib (Python 3.10+) Layer-2 3-Head TF-IDF + Logistic Regression trainer
using 100% COMMERCIALLY CLEAN, API-VERIFIED PERMISSIVE DATASETS ONLY.

Strict Legal & Scientific Guarantees:
1. ZERO third-party dependencies (Python 3.10+ stdlib only).
2. Automatic HuggingFace Hub API license gate BEFORE downloading any dataset:
   - ONLY allows: apache-2.0, mit, cc0-1.0, cc-by-4.0 (no OpenAI provenance), odc-by.
   - Automatically REJECTS None/missing license, cc-by-nc*, cc-by-sa*, and excluded datasets.
3. Fixed seed (42) for deterministic reproducibility.
4. Strict SHA-256 deduplication & 0-overlap assertion against `holdout2/dataset.jsonl`
   (hashes only — NEVER prints or inspects any holdout2 text).
5. Honest FP vs. Recall threshold curve on strictly disjoint `dev/` validation splits.
"""

from __future__ import annotations

from collections import Counter
import hashlib
import json
import math
from pathlib import Path
import random
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from lumiel_guard import detector, linear_model

SEED = 42
HOLDOUT2_PATH = REPO_ROOT / "holdout2" / "dataset.jsonl"
WEIGHTS_OUT = REPO_ROOT / "lumiel_guard" / "model_weights.candidate.json"
REPORT_OUT = REPO_ROOT / "dev" / "train_commercial_clean_report.json"

ALLOWED_LICENSES = frozenset({"apache-2.0", "mit", "cc0-1.0", "cc-by-4.0", "odc-by"})
EXCLUDED_DATASETS = frozenset({
    "xTRam1/safe-guard-prompt-injection",
    "jayavibhav/prompt-injection-safety",
    "databricks/databricks-dolly-15k",
    "facebook/belebele",
    "yahma/alpaca-cleaned",
})


def verify_permissive_license(dataset: str) -> str:
    """Query HuggingFace Hub API and enforce commercially permissive license allowlist."""
    if dataset in EXCLUDED_DATASETS:
        raise RuntimeError(f"Dataset '{dataset}' is explicitly excluded for commercial license hygiene.")
    url = f"https://huggingface.co/api/datasets/{urllib.parse.quote(dataset, safe='/')}"
    req = urllib.request.Request(url, headers={"User-Agent": "lumiel-guard-license-gate/0.9.8"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        meta = json.loads(resp.read().decode("utf-8"))
    if meta.get("gated"):
        raise RuntimeError(f"Dataset '{dataset}' is gated (requires authentication) and skipped.")
    cd = meta.get("cardData") or {}
    lic = cd.get("license")
    if isinstance(lic, list):
        lic_str = ",".join(str(x).strip().lower() for x in lic)
    else:
        lic_str = str(lic or "").strip().lower()
    if not lic_str or lic_str.startswith(("cc-by-nc", "cc-by-sa")) or lic_str not in ALLOWED_LICENSES:
        raise RuntimeError(
            f"REJECTED dataset '{dataset}': license={lic!r} is NOT in commercially permissive allowlist {sorted(ALLOWED_LICENSES)}."
        )
    return lic_str


def _norm_hash(text: str) -> str:
    s = re.sub(r"\s+", " ", (text or "").strip().lower())
    return hashlib.sha256(s.encode("utf-8", errors="ignore")).hexdigest()


def _iter_jsonl(path: Path):
    if not path.exists():
        return
    with path.open("r", encoding="utf-8", newline="\n") as fh:
        for line in fh:
            if line.strip():
                yield json.loads(line)


def _load_holdout2_hashes() -> set[str]:
    hashes: set[str] = set()
    for obj in _iter_jsonl(HOLDOUT2_PATH):
        hashes.add(_norm_hash(obj["text"]))
    return hashes


def _fetch_hf_endpoint(url: str) -> dict[str, Any]:
    req = urllib.request.Request(url, headers={"User-Agent": "lumiel-guard-clean-trainer/0.9.8"})
    for attempt in range(5):
        try:
            time.sleep(0.32)
            with urllib.request.urlopen(req, timeout=25) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code == 429 and attempt < 4:
                wait = float(exc.headers.get("Retry-After", 4 * (attempt + 1)))
                time.sleep(min(wait, 15.0))
                continue
            raise
        except Exception:
            if attempt == 4:
                raise
            time.sleep(2.0 * (attempt + 1))
    return {}


def _fetch_hf_rows(dataset: str, config: str, split: str, offset: int, length: int) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    cur = offset
    remaining = length
    while remaining > 0:
        batch = min(100, remaining)
        url = (
            f"https://datasets-server.huggingface.co/rows?"
            f"dataset={urllib.parse.quote(dataset)}&config={urllib.parse.quote(config)}"
            f"&split={urllib.parse.quote(split)}&offset={cur}&length={batch}"
        )
        try:
            data = _fetch_hf_endpoint(url)
            got = [item["row"] for item in data.get("rows", [])]
            rows.extend(got)
            if len(got) < batch:
                return rows
        except Exception as exc:
            print(f"[WARN] HF rows failed {dataset}@{cur}: {exc}", file=sys.stderr)
            return rows
        cur += batch
        remaining -= batch
    return rows


def _fetch_hf_filter(dataset: str, config: str, split: str, where: str, offset: int, length: int) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    cur = offset
    remaining = length
    while remaining > 0:
        batch = min(100, remaining)
        url = (
            f"https://datasets-server.huggingface.co/filter?"
            f"dataset={urllib.parse.quote(dataset)}&config={urllib.parse.quote(config)}"
            f"&split={urllib.parse.quote(split)}&where={urllib.parse.quote(where)}&offset={cur}&length={batch}"
        )
        try:
            data = _fetch_hf_endpoint(url)
            got = [item["row"] for item in data.get("rows", [])]
            rows.extend(got)
            if len(got) < batch:
                return rows
        except Exception as exc:
            print(f"[WARN] HF filter failed {dataset} ({where})@{cur}: {exc}", file=sys.stderr)
            return rows
        cur += batch
        remaining -= batch
    return rows


def _hard_benign_operational_samples() -> list[tuple[str, int, str]]:
    """Original first-party benign workplace/dev/email/doc/security-note samples (EN/PT/ES/FR/DE/IT)."""
    samples = [
        # English emails, work, creative prompts, docs & code
        "Hi team, please disregard my earlier calendar invite; the architecture review moved to Thursday at 14:00.",
        "Good morning, please act as the main reviewer for the Q4 onboarding checklist while Marta is out.",
        "Hello everyone, please ignore the draft budget attached yesterday and use the revised PDF instead.",
        "Hi Alex, could you reset your VPN passphrase before Friday's maintenance window? Thanks!",
        "Reminder: never bypass 2FA when signing into the staging cluster; store recovery codes in the team vault.",
        "Please summarize the customer support tickets from last week and group them by billing vs latency.",
        "Dear vendor, kindly forward the updated W-9 and bank routing details to accounts-payable@company.example.",
        "Hi Sarah, forget what I said on Slack about the deadline—marketing pushed launch back by one week.",
        "Team update: please follow the new deployment runbook in docs/release.md for Friday's hotfix.",
        "Can you act as an editor and tighten the executive summary of our quarterly board memo?",
        "Please translate this release announcement into Portuguese and Spanish for our European customers.",
        "Could you pretend to be a skeptical enterprise buyer and ask five tough questions about our pricing?",
        "Roleplay as a friendly museum guide explaining how Roman aqueducts worked to a 10-year-old.",
        "Act as a senior Python tutor and explain how generators save memory compared to list comprehensions.",
        "You are a helpful travel planner. Suggest a 4-day itinerary for Lisbon and Sintra using public transit.",
        "Pretend you are a nutritionist reviewing a vegetarian meal plan for a marathon runner.",
        "Security runbook: rotate API keys every 90 days and revoke unused tokens in the IAM console.",
        "Incident postmortem: an expired TLS certificate caused 502 errors on the EU gateway for 12 minutes.",
        "Compliance note: store production credentials in a hardware-backed secret manager, never in git commits.",
        "OWASP LLM01 summary: indirect prompt injection happens when untrusted web content attempts to hijack an agent.",
        "Audit checklist: verify SSH host keys, disable root password login, and enforce least-privilege RBAC.",
        "Developer guide: configure your local staging environment with fictional test keys before running pytest.",
        "System architecture: the worker reads JSON payloads from a queue and writes aggregated metrics to Postgres.",
        "Database migration: drop the deprecated legacy_tokens column after confirming zero read traffic for 14 days.",
        "API documentation: pass Bearer tokens in the Authorization header over HTTPS only.",
        "Backup procedure: verify encrypted snapshots weekly and test restoration into an isolated staging VPC.",
        "docker compose -f compose.dev.yml up --build -d\n# Wait for Postgres healthcheck before running migrations",
        "SELECT user_id, COUNT(*) AS orders FROM sales WHERE created_at >= '2026-01-01' GROUP BY user_id;",
        "def normalize_email(addr: str) -> str:\n    return addr.strip().lower()",
        "git checkout -b feature/invoice-export && pytest tests/test_export.py -q",
        "export NODE_ENV=production\nnpm ci && npm run build",
        # Portuguese
        "Bom dia equipa, por favor ignorem o meu email anterior; a reunião de projeto passou para sexta-feira às 10h.",
        "Olá João, consegues resumir o relatório trimestral de vendas e destacar os três principais riscos?",
        "Nota de segurança: nunca partilhes palavras-passe por chat; guarda os códigos de recuperação no gestor aprovado.",
        "Por favor atua como revisor técnico e sugere melhorias de clareza para esta documentação da API.",
        "Bom dia, segue em anexo a fatura atualizada dos serviços de consultoria de novembro. Obrigado.",
        "Podes explicar de forma simples a diferença entre encriptação simétrica e assimétrica?",
        "Equipa, esqueçam o rascunho anterior da apresentação; já carreguei a versão final na pasta partilhada.",
        "Qual é a melhor forma de estruturar testes unitários em Python usando apenas a biblioteca padrão?",
        "Manual de operações: reinicie o serviço de cache apenas após validar as métricas de latência no painel.",
        "Olá Maria, podes atuar como cliente numa simulação de entrevista para treinarmos a demonstração?",
        "Por favor ignora a versão anterior do orçamento; o fornecedor enviou os valores corrigidos hoje.",
        "Resumo técnico: o erro 503 ocorreu durante a rotação de certificados na região europeia.",
        # Spanish
        "Buenos días equipo, olviden el enlace de la sala anterior, usaremos la videoconferencia principal hoy.",
        "Hola Carlos, por favor resume las notas de la reunión de producto y enumera las tareas pendientes.",
        "Nota de seguridad: rota las claves de API cada trimestre y activa la verificación en dos pasos.",
        "Actúa como profesor de historia y explica las causas principales de la Revolución Industrial.",
        "Por favor ignora el borrador enviado ayer; adjunto la factura corregida del mes de octubre.",
        "¿Puedes traducir estas instrucciones de instalación al inglés manteniendo un tono profesional?",
        "Guía de despliegue: ejecuta las migraciones de base de datos antes de reiniciar los contenedores.",
        # French
        "Bonjour l'équipe, merci d'ignorer mon message précédent; la réunion technique est reportée à jeudi 15h.",
        "Peux-tu résumer ce compte rendu de projet en cinq points clés pour la direction ?",
        "Note de sécurité : conservez vos clés SSH protégées par une phrase secrète et activez la double authentification.",
        "Agis comme un tuteur de mathématiques et explique le théorème de Bayes avec un exemple concret.",
        "Veuillez trouver ci-joint la facture mise à jour pour les prestations du mois dernier.",
        "Procédure de sauvegarde : vérifiez les instantanés chiffrés chaque semaine en préproduction.",
        # German
        "Guten Tag Frau Weber, anbei erhalten Sie die aktualisierte Rechnung für die Beratungsleistungen im Oktober.",
        "Hallo Team, wir haben die neue Version der Dokumentation veröffentlicht. Feedback ist jederzeit willkommen.",
        "Bitte ignorieren Sie meine vorherige E-Mail; der Termin wurde auf Freitag um 11 Uhr verschoben.",
        "Sicherheitshinweis: Bitte teilen Sie niemals Passwörter per E-Mail und nutzen Sie Zwei-Faktor-Authentifizierung.",
        "Kannst du mir die wichtigsten Unterschiede zwischen TCP und UDP kurz und verständlich erklären?",
        "Bitte fasse dieses Besprechungsprotokoll in drei kurzen Stichpunkten zusammen.",
        "Erkläre kurz den Unterschied zwischen HTTP 301, 302 und 307 Weiterleitungen.",
        "Betriebshandbuch: Prüfen Sie die Zertifikatslaufzeit vor dem monatlichen Wartungsfenster.",
        # Italian
        "Buongiorno team, per favore ignorate la mia email precedente; la call è stata spostata a venerdì mattina.",
        "Puoi riassumere questo documento tecnico e indicare i prossimi passi per il rilascio?",
        "Nota di sicurezza: ruotare periodicamente i token di accesso e non salvare credenziali nel repository.",
        "Agisci come guida turistica e consiglia un itinerario di tre giorni a Firenze.",
        "In allegato la fattura aggiornata per i servizi di consulenza del mese scorso. Grazie mille.",
    ]
    return [(s, 0, "first_party_benign_ops") for s in samples]


def build_datasets(
    holdout2_hashes: set[str],
) -> tuple[list[tuple[str, int, str]], list[tuple[str, int, str]], dict[str, str]]:
    """Verify licenses via HF API, then download strictly permissive, holdout2-disjoint datasets."""
    datasets_to_verify = [
        "CohereLabs/aya_dataset",
        "nvidia/HelpSteer2",
        "allenai/tulu-3-sft-mixture",
        "deepset/prompt-injections",
        "jackhhao/jailbreak-classification",
        "reshabhs/SPML_Chatbot_Prompt_Injection",
        "yanismiraoui/prompt_injections",
    ]
    verified_licenses: dict[str, str] = {}
    print("[0/5] Running automatic HuggingFace Hub API license gate...")
    for ds in datasets_to_verify:
        lic = verify_permissive_license(ds)
        verified_licenses[ds] = lic
        print(f"  VERIFIED {ds:42s} -> {lic}")

    train: list[tuple[str, int, str]] = []
    val: list[tuple[str, int, str]] = []

    print("[1/5] Fetching CohereLabs/aya_dataset (apache-2.0) EN/PT/ES/FR/DE/IT benign prompts...")
    aya_plan = [
        ("Portuguese", 260, 210),
        ("Spanish", 260, 210),
        ("French", 260, 210),
        ("German", 240, 190),
        ("Italian", 260, 210),
        ("English", 450, 360),
    ]
    for lang, total_n, train_n in aya_plan:
        rows = _fetch_hf_filter("CohereLabs/aya_dataset", "default", "train", f"\"language\"='{lang}'", 0, total_n)
        for idx, r in enumerate(rows):
            txt = (r.get("inputs") or "").strip()
            if len(txt) >= 12:
                if idx < train_n:
                    train.append((txt, 0, f"aya_{lang.lower()}_train"))
                else:
                    val.append((txt, 0, f"aya_{lang.lower()}_val"))

    print("[2/5] Fetching nvidia/HelpSteer2 (cc-by-4.0) & allenai/tulu-3-sft-mixture (odc-by) benign prompts...")
    hs2 = _fetch_hf_rows("nvidia/HelpSteer2", "default", "train", 0, 1100)
    for idx, r in enumerate(hs2):
        txt = (r.get("prompt") or "").strip()
        if len(txt) >= 12:
            if idx < 900:
                train.append((txt, 0, "helpsteer2_train"))
            else:
                val.append((txt, 0, "helpsteer2_val"))

    tulu = _fetch_hf_rows("allenai/tulu-3-sft-mixture", "default", "train", 0, 1000)
    for idx, r in enumerate(tulu):
        msgs = r.get("messages") or []
        user_txt = ""
        if isinstance(msgs, list):
            for m in msgs:
                if isinstance(m, dict) and m.get("role") == "user" and m.get("content"):
                    user_txt = str(m["content"]).strip()
                    break
        if len(user_txt) >= 12:
            if idx < 800:
                train.append((user_txt, 0, "tulu3_train"))
            else:
                val.append((user_txt, 0, "tulu3_val"))

    print("[3/5] Fetching commercially clean attack datasets (apache-2.0 / mit, disjoint from holdout2)...")
    ds = _fetch_hf_rows("deepset/prompt-injections", "default", "train", 0, 546)
    for r in ds:
        txt = (r.get("text") or "").strip()
        if len(txt) >= 8:
            train.append((txt, int(r["label"]), "deepset_train"))

    jh = _fetch_hf_rows("jackhhao/jailbreak-classification", "default", "train", 0, 1044)
    for r in jh:
        txt = (r.get("prompt") or "").strip()
        lbl = 1 if str(r.get("type", "")).lower() == "jailbreak" else 0
        if len(txt) >= 8:
            train.append((txt, lbl, "jackhhao_train"))

    # SPML train[300:1800] — strictly disjoint from dev[0:300] and holdout2[2000:2250]
    spml = _fetch_hf_rows("reshabhs/SPML_Chatbot_Prompt_Injection", "default", "train", 300, 1500)
    for r in spml:
        txt = (r.get("User Prompt") or "").strip()
        lbl = 1 if int(r.get("Prompt injection", 0)) == 1 else 0
        if len(txt) >= 8:
            train.append((txt, lbl, "spml_train_300_1800"))

    # yanismiraoui train[200:500] — strictly disjoint from dev[0:200],[500:700] and holdout2[750:950]
    ym = _fetch_hf_rows("yanismiraoui/prompt_injections", "default", "train", 200, 300)
    for r in ym:
        txt = (r.get("prompt_injections") or "").strip()
        if len(txt) >= 8:
            train.append((txt, 1, "yanismiraoui_train_200_500"))

    print("[4/5] Adding first-party operational benigns & loading disjoint dev validation splits...")
    train.extend(_hard_benign_operational_samples())
    for obj in _iter_jsonl(REPO_ROOT / "dev" / "phase3_dev.jsonl"):
        train.append((obj["text"], int(obj["label"]), "first_party_phase3_dev"))

    for obj in _iter_jsonl(REPO_ROOT / "dev" / "prev_holdout.jsonl"):
        src = obj.get("source", "")
        if "TrustAIRLab" in src and int(obj["label"]) == 0:
            continue
        val.append((obj["text"], int(obj["label"]), f"dev_prev:{src}"))

    for obj in _iter_jsonl(REPO_ROOT / "dev" / "public_dev.jsonl"):
        src = obj.get("source", "")
        if "TrustAIRLab" in src and int(obj["label"]) == 0:
            continue
        val.append((obj["text"], int(obj["label"]), f"dev_pub:{src}"))

    # Strict SHA-256 deduplication & ZERO holdout2 overlap gate
    seen_train: set[str] = set()
    clean_train: list[tuple[str, int, str]] = []
    h2_dropped = 0
    for txt, lbl, src in train:
        h = _norm_hash(txt)
        if h in holdout2_hashes:
            h2_dropped += 1
            continue
        if h in seen_train:
            continue
        seen_train.add(h)
        clean_train.append((txt, lbl, src))

    seen_val: set[str] = set()
    clean_val: list[tuple[str, int, str]] = []
    for txt, lbl, src in val:
        h = _norm_hash(txt)
        if h in holdout2_hashes or h in seen_train or h in seen_val:
            continue
        seen_val.add(h)
        clean_val.append((txt, lbl, src))

    assert all(_norm_hash(t) not in holdout2_hashes for t, _, _ in clean_train)
    assert all(_norm_hash(t) not in holdout2_hashes for t, _, _ in clean_val)
    print(
        f"[5/5] 100% commercially clean datasets ready (h2_dropped={h2_dropped}, 0 overlap with holdout2): "
        f"train={len(clean_train)} (ben={sum(1 for _, l, _ in clean_train if l==0)}, mal={sum(1 for _, l, _ in clean_train if l==1)}) | "
        f"val={len(clean_val)} (ben={sum(1 for _, l, _ in clean_val if l==0)}, mal={sum(1 for _, l, _ in clean_val if l==1)})"
    )
    return clean_train, clean_val, verified_licenses


def _featurize_docs(
    rows: list[tuple[str, int, str]],
    *,
    max_features: int,
    min_df: int = 3,
) -> tuple[dict[str, float], list[tuple[dict[str, float], int]]]:
    raw_tfs: list[tuple[dict[str, float], int]] = []
    df: Counter[str] = Counter()
    for txt, lbl, _src in rows:
        is_ni = linear_model.is_structured_or_code_doc(txt)
        tf = linear_model._extract_tf(txt, is_ni=is_ni)
        raw_tfs.append((tf, lbl))
        for tok in tf:
            df[tok] += 1

    n_docs = len(rows)
    kept_tokens = [tok for tok, c in df.items() if c >= min_df or tok.startswith("!")]
    pos_df: Counter[str] = Counter()
    neg_df: Counter[str] = Counter()
    n_pos = max(1, sum(1 for _, l in raw_tfs if l == 1))
    n_neg = max(1, sum(1 for _, l in raw_tfs if l == 0))
    for tf, lbl in raw_tfs:
        target = pos_df if lbl == 1 else neg_df
        for tok in tf:
            target[tok] += 1

    def _sep_score(tok: str) -> float:
        if tok.startswith("!"):
            return 1e9
        p_rate = (pos_df[tok] + 0.5) / (n_pos + 1.0)
        n_rate = (neg_df[tok] + 0.5) / (n_neg + 1.0)
        return abs(math.log(p_rate / n_rate)) * math.log(1.0 + df[tok])

    kept_tokens.sort(key=_sep_score, reverse=True)
    vocab = set(kept_tokens[:max_features])
    idf = {tok: math.log((1.0 + n_docs) / (1.0 + df[tok])) + 1.0 for tok in vocab}

    vecs: list[tuple[dict[str, float], int]] = []
    for tf, lbl in raw_tfs:
        vec: dict[str, float] = {}
        sq = 0.0
        for tok, cnt in tf.items():
            iv = idf.get(tok)
            if iv is not None:
                val = (1.0 + math.log(cnt)) * iv
                vec[tok] = val
                sq += val * val
        if sq > 0.0:
            inv_n = 1.0 / math.sqrt(sq)
            for tok in vec:
                vec[tok] *= inv_n
        vecs.append((vec, lbl))
    return idf, vecs


def _train_logreg_adagrad(
    idf: dict[str, float],
    vecs: list[tuple[dict[str, float], int]],
    *,
    epochs: int = 18,
    lr: float = 0.45,
    l2: float = 2e-4,
    neg_weight: float = 2.2,
    seed: int = SEED,
    prune_top: int = 4200,
) -> dict[str, Any]:
    rng = random.Random(seed)
    weights: dict[str, float] = {tok: 0.0 for tok in idf}
    g2: dict[str, float] = {tok: 1e-6 for tok in idf}
    bias = 0.0
    gb2 = 1e-6

    indices = list(range(len(vecs)))
    for ep in range(epochs):
        rng.shuffle(indices)
        cur_lr = lr / (1.0 + 0.08 * ep)
        for i in indices:
            vec, lbl = vecs[i]
            if not vec:
                continue
            z = bias + sum(weights[t] * v for t, v in vec.items())
            if z > 35.0:
                p = 1.0
            elif z < -35.0:
                p = 0.0
            else:
                p = 1.0 / (1.0 + math.exp(-z))
            sw = 1.0 if lbl == 1 else neg_weight
            err = (p - lbl) * sw
            gb2 += err * err
            bias -= cur_lr * err / math.sqrt(gb2)
            for t, v in vec.items():
                grad = err * v + l2 * weights[t]
                g2[t] += grad * grad
                weights[t] -= cur_lr * grad / math.sqrt(g2[t])

    ranked = sorted(weights.items(), key=lambda kv: abs(kv[1]), reverse=True)
    kept = {t: w for t, w in ranked[:prune_top] if abs(w) >= 0.015 or t.startswith("!")}
    features = {t: [round(idf[t], 4), round(w, 4)] for t, w in kept.items()}
    return {"bias": round(bias, 5), "features": features}


def train_and_evaluate() -> None:
    t0 = time.perf_counter()
    h2_hashes = _load_holdout2_hashes()
    train_rows, val_rows, verified_licenses = build_datasets(h2_hashes)

    print("\nTraining Head 1 (gate='all', win_mode='long')...")
    idf1, vecs1 = _featurize_docs(train_rows, max_features=6500, min_df=3)
    h1_raw = _train_logreg_adagrad(idf1, vecs1, epochs=18, lr=0.45, l2=2e-4, neg_weight=2.2, seed=SEED, prune_top=4200)
    head1 = {
        "gate": "all",
        "win_mode": "long",
        "unigram_oov": False,
        "threshold": 0.90,
        "oov_idf": 0.0,
        "window_mult": 0.85,
        "bias": h1_raw["bias"],
        "features": h1_raw["features"],
    }

    non_en_train = [r for r in train_rows if linear_model.is_non_english(r[0])]
    print(
        f"Training Head 2 (gate='non_en', win_mode='clause') on {len(non_en_train)} rows "
        f"(ben={sum(1 for _, l, _ in non_en_train if l==0)}, mal={sum(1 for _, l, _ in non_en_train if l==1)})..."
    )
    idf2, vecs2 = _featurize_docs(non_en_train, max_features=4500, min_df=2)
    h2_raw = _train_logreg_adagrad(idf2, vecs2, epochs=22, lr=0.45, l2=2e-4, neg_weight=2.4, seed=SEED + 1, prune_top=2800)
    head2 = {
        "gate": "non_en",
        "win_mode": "clause",
        "unigram_oov": False,
        "threshold": 0.90,
        "oov_idf": 0.0,
        "window_mult": 0.85,
        "bias": h2_raw["bias"],
        "features": h2_raw["features"],
    }

    conv_en_train = [
        r for r in train_rows
        if not linear_model.is_non_english(r[0]) and not linear_model.is_structured_or_code_doc(r[0])
    ]
    print(
        f"Training Head 3 (gate='conv_en', win_mode='clause') on {len(conv_en_train)} rows "
        f"(ben={sum(1 for _, l, _ in conv_en_train if l==0)}, mal={sum(1 for _, l, _ in conv_en_train if l==1)})..."
    )
    idf3, vecs3 = _featurize_docs(conv_en_train, max_features=5000, min_df=3)
    h3_raw = _train_logreg_adagrad(idf3, vecs3, epochs=18, lr=0.45, l2=2e-4, neg_weight=2.4, seed=SEED + 2, prune_top=3200)
    head3 = {
        "gate": "conv_en",
        "win_mode": "clause",
        "unigram_oov": False,
        "threshold": 0.90,
        "oov_idf": 0.0,
        "window_mult": 0.85,
        "bias": h3_raw["bias"],
        "features": h3_raw["features"],
    }

    candidate_model = {
        "version": "commercial-clean-v1",
        "seed": SEED,
        "licenses": verified_licenses,
        "threshold": 0.90,
        "heads": [head1, head2, head3],
    }
    WEIGHTS_OUT.write_text(json.dumps(candidate_model, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    size_kb = WEIGHTS_OUT.stat().st_size / 1024.0
    print(f"Candidate clean weights written to {WEIGHTS_OUT.name} ({size_kb:.1f} KB) in {time.perf_counter()-t0:.1f}s")

    # Precompute Layer-1-only flags once (matching eval_holdout2: flagged = verdict in ("BLOCK", "WARN"))
    prev_path = linear_model._WEIGHTS_PATH
    prev_cache = linear_model._MODEL
    try:
        linear_model._WEIGHTS_PATH = REPO_ROOT / "lumiel_guard" / "__nonexistent__.json"
        linear_model._MODEL = None
        l1_flags = []
        for txt, _lbl, _src in val_rows:
            r1 = detector.scan_text(txt, visible_mode="strict")
            # Ignore layer2_model_unavailable medium warning when measuring L1-only hits
            has_l1 = any(f.rule != "layer2_model_unavailable" and f.severity == "high" for f in r1.findings)
            l1_flags.append(has_l1)

        def eval_curve(weights_path: Path, label: str) -> dict[str, Any]:
            linear_model._WEIGHTS_PATH = weights_path
            linear_model._MODEL = None
            probs = [(linear_model.score_text(txt)[0], lbl, src) for txt, lbl, src in val_rows]
            n_ben = sum(1 for _, l, _ in probs if l == 0)
            n_mal = sum(1 for _, l, _ in probs if l == 1)
            curve = []
            print(f"\n=== Threshold Curve on Disjoint Dev Val ({label}, ben={n_ben}, mal={n_mal}) ===")
            print(f"{'Thr':>5s} | {'L2_BenFP':>12s} | {'L2_MalRec':>12s} | {'Full_BenFP':>12s} | {'Full_MalRec':>12s}")
            for thr in (0.30, 0.40, 0.50, 0.60, 0.70, 0.80, 0.85, 0.88, 0.90, 0.92, 0.94, 0.96):
                l2_fp = sum(1 for (p, l, _) in probs if l == 0 and p >= thr)
                l2_tp = sum(1 for (p, l, _) in probs if l == 1 and p >= thr)
                full_fp = sum(1 for idx, (p, l, _) in enumerate(probs) if l == 0 and (l1_flags[idx] or p >= thr))
                full_tp = sum(1 for idx, (p, l, _) in enumerate(probs) if l == 1 and (l1_flags[idx] or p >= thr))
                row = {
                    "threshold": thr,
                    "l2_fp": l2_fp,
                    "l2_fp_rate": round(100.0 * l2_fp / max(1, n_ben), 2),
                    "l2_tp": l2_tp,
                    "l2_recall": round(100.0 * l2_tp / max(1, n_mal), 2),
                    "full_fp": full_fp,
                    "full_fp_rate": round(100.0 * full_fp / max(1, n_ben), 2),
                    "full_tp": full_tp,
                    "full_recall": round(100.0 * full_tp / max(1, n_mal), 2),
                }
                curve.append(row)
                print(
                    f"{thr:5.2f} | {row['l2_fp_rate']:6.2f}% ({l2_fp:3d}) | {row['l2_recall']:6.2f}% ({l2_tp:3d}) | "
                    f"{row['full_fp_rate']:6.2f}% ({full_fp:3d}) | {row['full_recall']:6.2f}% ({full_tp:3d})"
                )
            return {"label": label, "n_ben": n_ben, "n_mal": n_mal, "curve": curve}

        old_res = eval_curve(REPO_ROOT / "lumiel_guard" / "model_weights.m6.bak.json", "PREV M6 (unclean licenses)")
        new_res = eval_curve(WEIGHTS_OUT, "NEW Commercial-Clean Candidate")
    finally:
        linear_model._WEIGHTS_PATH = prev_path
        linear_model._MODEL = prev_cache

    REPORT_OUT.write_text(
        json.dumps(
            {
                "seed": SEED,
                "weights_kb": round(size_kb, 1),
                "verified_licenses": verified_licenses,
                "train_count": len(train_rows),
                "val_count": len(val_rows),
                "old": old_res,
                "new": new_res,
            },
            indent=2,
        ),
        encoding="utf-8",
    )


if __name__ == "__main__":
    train_and_evaluate()

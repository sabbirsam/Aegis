"""Train the Aegis Shield ML layer and export it as dependency-free JSON.

    python tools/train_model.py                      # synthetic bootstrap model (default)
    python tools/train_model.py --csv labeled.csv    # retrain on a real labelled corpus

!!! The shipped model is a BOOTSTRAP model trained on SYNTHETIC feature vectors. !!!
No real malware was used or is available. It only encodes the same expert priors as the heuristic
layer, with noise and class overlap, so the pipeline has a working, explainable ML layer out of the
box. It is designed to be retrained on real labelled corpora.

Expected CSV format for real data (one row per file, produced by running
``aegis.engine.features.extract`` over a labelled corpus in an isolated lab):

    sha256,label,<feature_1>,<feature_2>,...
    3f9a...,1,7.81,7.95,1,0,...

* ``label``: 1 = malicious, 0 = benign (required).
* ``sha256``: optional, ignored for training (used for de-duplication / split by hash).
* feature columns: any subset of ``ML_FEATURES`` below; missing columns are filled with 0.
  ``is_pe`` / ``is_script`` are needed to route rows to the per-kind model segments
  (``SEGMENT_FEATURES``); rows that are neither PE nor script are ignored.
Never commit the corpus itself; only the exported JSON weights.
"""
from __future__ import annotations

import argparse
import csv
import datetime as _dt
import json
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
MODELS_DIR = ROOT / "data" / "models"

# One logistic model per file kind ("segment"), so PE-only features never explain a script verdict.
SEGMENT_FEATURES = {
    "pe": ["size_log", "entropy", "max_section_entropy", "num_sections", "exec_writable_sections",
           "ep_outside_first_section", "ep_in_last_section", "packer_sections", "imports_log",
           "api_injection", "api_keylog", "api_crypto", "api_network", "api_persistence", "api_antidebug",
           "overlay_ratio", "timestamp_anomaly", "is_signed", "resource_ratio", "installer_markers",
           "double_extension", "rtlo", "in_temp", "in_downloads"],
    "script": ["size_log", "entropy", "b64_blobs", "obfuscation_ratio", "download_exec", "download_only",
               "hidden_window", "encoded_command", "double_extension", "rtlo", "in_temp", "in_downloads"],
}
ML_FEATURES = sorted({f for fs in SEGMENT_FEATURES.values() for f in fs} | {"is_pe", "is_script"})
CLIP = {"size_log": (0, 10), "num_sections": (0, 20), "exec_writable_sections": (0, 5),
        "packer_sections": (0, 3), "api_injection": (0, 6), "api_keylog": (0, 6), "api_crypto": (0, 6),
        "api_network": (0, 8), "api_persistence": (0, 6), "api_antidebug": (0, 6), "b64_blobs": (0, 10)}

DISCLAIMER = (
    "BOOTSTRAP MODEL - trained ONLY on SYNTHETIC feature vectors generated from expert priors. "
    "No real malware was used. Accuracy figures describe the synthetic distribution, NOT real-world "
    "performance. Retrain on a real labelled corpus (tools/train_model.py --csv) before relying on it."
)


# ----------------------------------------------------------------------------- synthetic data
def _b(rng, p, n):
    return (rng.random(n) < p).astype(float)


def _profile_pe(rng, n, malicious: bool) -> dict[str, np.ndarray]:
    f: dict[str, np.ndarray] = {}
    f["is_pe"] = np.ones(n)
    if not malicious:
        installer = _b(rng, 0.15, n)
        packed_benign = _b(rng, 0.04, n) * (1 - installer)
        f["size_log"] = rng.normal(5.8, 0.7, n)
        f["entropy"] = np.where(installer > 0, rng.normal(7.6, 0.2, n), rng.normal(6.0, 0.5, n))
        f["entropy"] = np.where(packed_benign > 0, rng.normal(7.3, 0.3, n), f["entropy"])
        f["max_section_entropy"] = np.where(packed_benign > 0, rng.normal(7.6, 0.25, n), rng.normal(6.4, 0.4, n))
        f["num_sections"] = rng.integers(3, 9, n).astype(float)
        f["exec_writable_sections"] = np.maximum(_b(rng, 0.02, n), packed_benign * _b(rng, 0.8, n))
        f["ep_outside_first_section"] = np.maximum(_b(rng, 0.06, n), packed_benign)
        f["ep_in_last_section"] = packed_benign * _b(rng, 0.6, n) + _b(rng, 0.02, n)
        f["packer_sections"] = packed_benign * _b(rng, 0.7, n)
        f["imports_log"] = np.where(packed_benign > 0, rng.normal(1.0, 0.3, n), rng.normal(2.1, 0.4, n))
        f["api_injection"] = rng.poisson(0.06, n)
        f["api_keylog"] = rng.poisson(0.15, n)
        f["api_crypto"] = rng.poisson(0.35, n)
        f["api_network"] = rng.poisson(0.8, n)
        f["api_persistence"] = rng.poisson(0.5, n)
        f["api_antidebug"] = rng.poisson(0.5, n)
        f["overlay_ratio"] = np.where(installer > 0, rng.uniform(0.5, 0.97, n), rng.beta(0.3, 12, n))
        f["timestamp_anomaly"] = _b(rng, 0.15, n)
        f["is_signed"] = np.where(installer > 0, _b(rng, 0.85, n), _b(rng, 0.55, n))
        f["resource_ratio"] = rng.beta(1.5, 7, n)
        f["installer_markers"] = installer
        f["double_extension"] = _b(rng, 0.002, n)
        f["rtlo"] = np.zeros(n)
        f["in_temp"] = _b(rng, 0.12, n)
        f["in_downloads"] = _b(rng, 0.15, n)
    else:
        packed = _b(rng, 0.5, n)
        f["size_log"] = rng.normal(5.3, 0.8, n)
        f["entropy"] = np.where(packed > 0, rng.normal(7.3, 0.35, n), rng.normal(6.3, 0.6, n))
        f["max_section_entropy"] = np.where(packed > 0, rng.normal(7.55, 0.3, n), rng.normal(6.6, 0.5, n))
        f["num_sections"] = rng.integers(2, 10, n).astype(float)
        f["exec_writable_sections"] = np.where(packed > 0, _b(rng, 0.6, n), _b(rng, 0.1, n))
        f["ep_outside_first_section"] = np.where(packed > 0, _b(rng, 0.6, n), _b(rng, 0.15, n))
        f["ep_in_last_section"] = np.where(packed > 0, _b(rng, 0.45, n), _b(rng, 0.05, n))
        f["packer_sections"] = packed * _b(rng, 0.45, n)
        f["imports_log"] = np.where(packed > 0, rng.normal(0.8, 0.35, n), rng.normal(1.8, 0.4, n))
        f["api_injection"] = np.where(packed > 0, rng.poisson(0.3, n), rng.poisson(1.6, n))
        f["api_keylog"] = rng.poisson(0.6, n)
        f["api_crypto"] = rng.poisson(1.0, n)
        f["api_network"] = np.where(packed > 0, rng.poisson(0.5, n), rng.poisson(1.8, n))
        f["api_persistence"] = rng.poisson(1.1, n)
        f["api_antidebug"] = rng.poisson(1.0, n)
        f["overlay_ratio"] = rng.beta(0.5, 4, n)
        f["timestamp_anomaly"] = _b(rng, 0.35, n)
        f["is_signed"] = _b(rng, 0.07, n)
        f["resource_ratio"] = rng.beta(1.2, 5, n)
        f["installer_markers"] = _b(rng, 0.03, n)
        f["double_extension"] = _b(rng, 0.07, n)
        f["rtlo"] = _b(rng, 0.02, n)
        f["in_temp"] = _b(rng, 0.4, n)
        f["in_downloads"] = _b(rng, 0.25, n)
    return f


def _profile_script(rng, n, malicious: bool) -> dict[str, np.ndarray]:
    f: dict[str, np.ndarray] = {"is_script": np.ones(n)}
    f["size_log"] = rng.normal(3.6 if not malicious else 3.8, 0.7, n)
    if not malicious:
        f["entropy"] = rng.normal(4.8, 0.4, n)
        f["b64_blobs"] = rng.poisson(0.15, n)
        f["obfuscation_ratio"] = rng.beta(0.8, 30, n)
        f["download_exec"] = _b(rng, 0.05, n)
        f["download_only"] = _b(rng, 0.12, n) * (1 - f["download_exec"])
        f["hidden_window"] = _b(rng, 0.05, n)
        f["encoded_command"] = _b(rng, 0.01, n)
        f["double_extension"] = _b(rng, 0.002, n)
        f["in_temp"] = _b(rng, 0.15, n)
        f["in_downloads"] = _b(rng, 0.1, n)
    else:
        # 40 % plain download cradles (little obfuscation), 60 % obfuscated droppers
        plain = _b(rng, 0.4, n)
        f["entropy"] = np.where(plain > 0, rng.normal(4.9, 0.4, n), rng.normal(5.4, 0.5, n))
        f["b64_blobs"] = np.where(plain > 0, rng.poisson(0.3, n), rng.poisson(2.0, n))
        f["obfuscation_ratio"] = np.where(plain > 0, rng.beta(0.8, 25, n), rng.beta(2, 5, n))
        f["download_exec"] = np.where(plain > 0, _b(rng, 0.85, n), _b(rng, 0.4, n))
        f["download_only"] = _b(rng, 0.25, n) * (1 - f["download_exec"])
        f["hidden_window"] = np.where(plain > 0, _b(rng, 0.65, n), _b(rng, 0.45, n))
        f["encoded_command"] = np.where(plain > 0, _b(rng, 0.15, n), _b(rng, 0.45, n))
        f["double_extension"] = _b(rng, 0.08, n)
        f["rtlo"] = _b(rng, 0.01, n)
        f["in_temp"] = _b(rng, 0.35, n)
        f["in_downloads"] = _b(rng, 0.3, n)
    return f


def _profile_data(rng, n) -> dict[str, np.ndarray]:
    return {"size_log": rng.normal(5.0, 1.2, n), "entropy": rng.uniform(2.0, 8.0, n),
            "in_temp": _b(rng, 0.15, n), "in_downloads": _b(rng, 0.2, n)}


def _to_matrix(parts: list[dict[str, np.ndarray]]) -> np.ndarray:
    rows = []
    for p in parts:
        n = len(next(iter(p.values())))
        m = np.zeros((n, len(ML_FEATURES)))
        for j, name in enumerate(ML_FEATURES):
            if name in p:
                m[:, j] = p[name]
        rows.append(m)
    X = np.vstack(rows)
    for j, name in enumerate(ML_FEATURES):
        lo, hi = CLIP.get(name, (0.0, 1.0 if name not in ("entropy", "max_section_entropy", "imports_log") else 8.0))
        X[:, j] = np.clip(X[:, j], lo, hi)
    return X


def synthetic_dataset(n: int = 24000, seed: int = 1337, label_noise: float = 0.02):
    """Return (X, y) over ML_FEATURES. Benign:malicious = 60:40; benign = PE/script/data files."""
    rng = np.random.default_rng(seed)
    n_ben = int(n * 0.6)
    n_mal = n - n_ben
    nb_pe, nb_sc = int(n_ben * 0.55), int(n_ben * 0.25)
    nm_pe = int(n_mal * 0.6)
    ben = [_profile_pe(rng, nb_pe, False), _profile_script(rng, nb_sc, False),
           _profile_data(rng, n_ben - nb_pe - nb_sc)]
    mal = [_profile_pe(rng, nm_pe, True), _profile_script(rng, n_mal - nm_pe, True)]
    X = np.vstack([_to_matrix(ben), _to_matrix(mal)])
    y = np.concatenate([np.zeros(n_ben), np.ones(n_mal)])
    flip = rng.random(len(y)) < label_noise
    y[flip] = 1 - y[flip]
    return X, y


def load_csv(path: Path):
    X, y = [], []
    with open(path, newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            if row.get("label") in (None, ""):
                continue
            y.append(float(row["label"]))
            X.append([float(row.get(f) or 0.0) for f in ML_FEATURES])
    if not y:
        raise SystemExit(f"no labelled rows in {path}")
    X = np.asarray(X)
    for j, name in enumerate(ML_FEATURES):
        if name in CLIP:
            X[:, j] = np.clip(X[:, j], *CLIP[name])
    return X, np.asarray(y)


# ----------------------------------------------------------------------------- training
def _metrics(y_true, prob, thr):
    pred = prob >= thr
    tp = int(((pred == 1) & (y_true == 1)).sum())
    fp = int(((pred == 1) & (y_true == 0)).sum())
    fn = int(((pred == 0) & (y_true == 1)).sum())
    tn = int(((pred == 0) & (y_true == 0)).sum())
    return {"threshold": thr, "precision": round(tp / max(1, tp + fp), 4), "recall": round(tp / max(1, tp + fn), 4),
            "false_positive_rate": round(fp / max(1, fp + tn), 4), "tp": tp, "fp": fp, "fn": fn, "tn": tn}


def banner(text: str) -> None:
    line = "!" * 100
    print(f"\n{line}\n!!! {text}\n{line}\n", file=sys.stderr)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--csv", type=Path, help="real labelled feature CSV (see module docstring)")
    ap.add_argument("--samples", type=int, default=24000)
    ap.add_argument("--seed", type=int, default=1337)
    ap.add_argument("--out", type=Path, default=MODELS_DIR)
    ap.add_argument("--version", default="0.1.0")
    args = ap.parse_args(argv)

    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import roc_auc_score
    from sklearn.model_selection import train_test_split
    from sklearn.preprocessing import StandardScaler

    synthetic = args.csv is None
    if synthetic:
        banner(DISCLAIMER)
        X, y = synthetic_dataset(args.samples, args.seed)
        source = "synthetic-bootstrap"
    else:
        X, y = load_csv(args.csv)
        source = f"csv:{args.csv.name}"

    thresholds = [0.5, 0.6, 0.85, 0.9, 0.97]
    created = _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")
    col = {f: i for i, f in enumerate(ML_FEATURES)}
    segments, seg_metrics = {}, {}
    all_y, all_p = [], []
    for seg, feats in SEGMENT_FEATURES.items():
        mask = X[:, col["is_pe"]] > 0.5 if seg == "pe" else (X[:, col["is_script"]] > 0.5) & (X[:, col["is_pe"]] < 0.5)
        idx = [col[f] for f in feats]
        Xs, ys = X[mask][:, idx], y[mask]
        if len(np.unique(ys)) < 2 or len(ys) < 50:
            print(f"segment {seg}: not enough labelled data, skipped", file=sys.stderr)
            continue
        Xtr, Xte, ytr, yte = train_test_split(Xs, ys, test_size=0.25, random_state=args.seed, stratify=ys)
        scaler = StandardScaler().fit(Xtr)
        scale = np.where(scaler.scale_ == 0, 1.0, scaler.scale_)
        clf = LogisticRegression(C=0.5, max_iter=2000).fit((Xtr - scaler.mean_) / scale, ytr)
        prob = clf.predict_proba((Xte - scaler.mean_) / scale)[:, 1]
        all_y.append(yte)
        all_p.append(prob)
        seg_metrics[seg] = {"n_train": int(len(ytr)), "n_test": int(len(yte)),
                            "positive_rate": round(float(ys.mean()), 4),
                            "roc_auc": round(float(roc_auc_score(yte, prob)), 4),
                            "at_threshold": [_metrics(yte, prob, t) for t in thresholds]}
        segments[seg] = {
            "features": feats,
            "mean": [round(float(v), 6) for v in scaler.mean_], "scale": [round(float(v), 6) for v in scale],
            "coef": [round(float(v), 6) for v in clf.coef_[0]], "intercept": round(float(clf.intercept_[0]), 6),
            "clip": [list(CLIP.get(f, (-1e9, 1e9))) for f in feats],
        }
    if not segments:
        raise SystemExit("no segment could be trained")
    yy, pp = np.concatenate(all_y), np.concatenate(all_p)
    metrics = {
        "model_version": args.version, "trained_on": source, "synthetic": synthetic,
        "disclaimer": DISCLAIMER if synthetic else "", "created": created,
        "roc_auc": round(float(roc_auc_score(yy, pp)), 4),
        "at_threshold": [_metrics(yy, pp, t) for t in thresholds],
        "segments": seg_metrics,
        "note": "Non-PE, non-script files have no ML segment; the ML layer is skipped for them.",
    }
    model = {
        "format": "logistic", "schema": 1, "version": args.version, "created": created,
        "trained_on": source, "synthetic": synthetic, "disclaimer": metrics["disclaimer"],
        "threshold": 0.6, "segments": segments,
        "metrics_summary": {"roc_auc": metrics["roc_auc"],
                            "fpr_at_0.6": metrics["at_threshold"][1]["false_positive_rate"]},
    }
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "aegis_model.json").write_text(json.dumps(model, indent=2), "utf-8")
    (args.out / "metrics.json").write_text(json.dumps(metrics, indent=2), "utf-8")

    print(f"model   -> {args.out / 'aegis_model.json'}")
    print(f"metrics -> {args.out / 'metrics.json'}")
    for name, block in [("overall", metrics)] + list(seg_metrics.items()):
        print(f"[{name}] ROC AUC {block['roc_auc']}")
        for m in block["at_threshold"]:
            print(f"  thr {m['threshold']:.2f}: precision {m['precision']:.3f} recall {m['recall']:.3f} "
                  f"FPR {m['false_positive_rate']:.4f}")
    if synthetic:
        banner("Metrics above are on SYNTHETIC data only. Retrain with --csv on a real labelled corpus.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

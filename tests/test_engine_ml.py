"""ML layer tests: JSON model loading, inference, explanations, graceful absence."""
from __future__ import annotations

import json

import pytest

from aegis import config
from aegis.engine import ml
from aegis.engine.features import FeatureDict

MODEL_PATH = config.bundled_data_dir() / "models" / "aegis_model.json"


def _pe(**kw) -> dict:
    base = {"is_pe": 1.0, "is_script": 0.0, "size_log": 5.5, "entropy": 6.0, "max_section_entropy": 6.3,
            "num_sections": 5, "imports_log": 2.1, "is_signed": 1.0}
    base.update(kw)
    return base


def test_bundled_model_loads_with_metadata():
    m = ml.load_model(MODEL_PATH)
    assert m.available, m.error
    assert m.version
    assert m.metadata["synthetic"] is True
    assert "SYNTHETIC" in m.metadata["disclaimer"]
    assert set(m.segments) == {"pe", "script"}


def test_metrics_report_exists():
    metrics = json.loads((MODEL_PATH.parent / "metrics.json").read_text("utf-8"))
    row = metrics["at_threshold"][0]
    assert {"precision", "recall", "false_positive_rate", "threshold"} <= set(row)


def test_suspicious_profile_scores_higher_and_explains():
    m = ml.load_model(MODEL_PATH)
    benign, _ = m.predict(_pe())
    bad, reasons = m.predict(_pe(max_section_entropy=7.9, entropy=7.7, imports_log=0.5, is_signed=0.0,
                                 api_injection=3, exec_writable_sections=2, in_temp=1))
    assert bad > 0.9 > 0.3 > benign
    assert reasons and all(r.startswith("ML: ") for r in reasons)
    assert any("injection" in r or "entropy" in r for r in reasons)


def test_script_segment():
    m = ml.load_model(MODEL_PATH)
    benign, _ = m.predict({"is_script": 1.0, "size_log": 3.0, "entropy": 4.7})
    bad, _ = m.predict({"is_script": 1.0, "size_log": 3.5, "entropy": 5.5, "download_exec": 1,
                        "hidden_window": 1, "encoded_command": 1, "obfuscation_ratio": 0.5, "b64_blobs": 3})
    assert bad > 0.9 and benign < 0.3


def test_data_files_have_no_ml_opinion():
    m = ml.load_model(MODEL_PATH)
    assert m.layer_result(FeatureDict({"is_pe": 0.0, "is_script": 0.0, "entropy": 7.9})) is None


def test_layer_result_shape():
    lr = ml.load_model(MODEL_PATH).layer_result(_pe())
    assert lr.name == "ml" and 0 <= lr.score <= 100


@pytest.mark.parametrize("content", ["", "{bad", json.dumps({"format": "xgboost"}),
                                     json.dumps({"format": "logistic", "features": ["a"], "coef": [1, 2]}),
                                     json.dumps({"format": "logistic", "schema": 99, "features": ["a"], "coef": [1]})])
def test_bad_model_disables_layer(tmp_path, content):
    p = tmp_path / "m.json"
    p.write_text(content, "utf-8")
    m = ml.load_model(p)
    assert not m.available
    assert m.predict(_pe()) == (0.0, [])
    assert m.layer_result(_pe()) is None


def test_missing_model_is_not_an_error(tmp_path):
    m = ml.load_model(tmp_path / "does-not-exist.json")
    assert not m.available and m.layer_result(_pe()) is None


def test_flat_logistic_format(tmp_path):
    doc = {"format": "logistic", "version": "t", "features": ["entropy"], "mean": [4.0], "scale": [1.0],
           "coef": [2.0], "intercept": 0.0}
    m = ml.MLModel(doc)
    assert m.available and m.supports({"is_pe": 0.0})
    p_hi, reasons = m.predict({"entropy": 7.0})
    p_lo, _ = m.predict({"entropy": 1.0})
    assert p_hi > 0.99 and p_lo < 0.01 and reasons
    assert m.predict({})[0] < 0.01  # missing features are treated as 0.0, like extract() does

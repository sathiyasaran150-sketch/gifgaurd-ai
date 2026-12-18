from pathlib import Path
import hashlib
import html
import json
import tempfile

import joblib
import pandas as pd
import streamlit as st

from gifguard_core import extract_upload_features, hybrid_decision, parse_blocks, rule_check

ROOT = Path(__file__).resolve().parent
MODEL_PATH = ROOT / "outputs" / "gifguard_model.joblib"
META_PATH = ROOT / "outputs" / "gifguard_metadata.json"
FEATURES_CSV = ROOT / "outputs" / "gifguard_features.csv"
BENIGN_DIR = ROOT / "data" / "benign"
SUSPICIOUS_DIR = ROOT / "data" / "suspicious"


@st.cache_resource
def load_artifacts():
    model = joblib.load(MODEL_PATH)
    meta = json.loads(META_PATH.read_text(encoding="utf-8"))
    return model, meta


@st.cache_data
def load_dataset_summary():
    if FEATURES_CSV.exists():
        return pd.read_csv(FEATURES_CSV)
    return None


def hex_ascii_dump(data: bytes, max_bytes: int = 128, start_offset: int = 0) -> str:
    chunk = data[:max_bytes]
    lines = []
    for i in range(0, len(chunk), 16):
        row = chunk[i : i + 16]
        hex_part = " ".join(f"{b:02X}" for b in row).ljust(47)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in row)
        lines.append(f"0x{start_offset + i:06X}  {hex_part}  |{ascii_part}|")
    if len(data) > max_bytes:
        lines.append(f"... ({len(data) - max_bytes:,} more bytes truncated)")
    return html.escape("\n".join(lines)) if lines else "&lt;empty&gt;"


def list_sample_files():
    samples = {}
    if BENIGN_DIR.exists():
        for p in sorted(BENIGN_DIR.glob("*.gif"))[:8]:
            samples[f"Benign · {p.name}"] = p
    if SUSPICIOUS_DIR.exists():
        for p in sorted(SUSPICIOUS_DIR.glob("*.gif"))[:12]:
            samples[f"Suspicious · {p.name}"] = p
    return samples


st.set_page_config(
    page_title="GIFGuard AI // Threat Console",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;600;700&display=swap');

:root {
    --bg-main: #060a14;
    --bg-card: #0c1324;
    --bg-card-2: #111b33;
    --border-cyber: rgba(56, 189, 248, 0.22);
    --cyan: #22d3ee;
    --blue: #38bdf8;
    --emerald: #10b981;
    --amber: #f59e0b;
    --crimson: #ef4444;
    --text-primary: #e2e8f0;
    --text-muted: #94a3b8;
}

.stApp {
    background: radial-gradient(circle at 15% 10%, rgba(14, 116, 144, 0.16), transparent 35%),
                radial-gradient(circle at 85% 15%, rgba(30, 58, 138, 0.18), transparent 40%),
                var(--bg-main);
    color: var(--text-primary);
    font-family: 'Inter', sans-serif;
}

[data-testid="stSidebar"] {
    background: #080d1a;
    border-right: 1px solid var(--border-cyber);
}

.cyber-hero {
    background: linear-gradient(135deg, rgba(12, 19, 36, 0.96), rgba(15, 23, 42, 0.92));
    border: 1px solid var(--border-cyber);
    border-radius: 14px;
    padding: 1.35rem 1.6rem;
    margin-bottom: 1rem;
    box-shadow: 0 0 32px rgba(6, 182, 212, 0.08);
}

.cyber-kicker {
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.74rem;
    letter-spacing: 0.14em;
    color: var(--cyan);
    text-transform: uppercase;
    margin-bottom: 0.35rem;
}

.cyber-title {
    font-size: 1.95rem;
    font-weight: 700;
    margin: 0;
    color: #f8fafc;
    letter-spacing: -0.02em;
}

.cyber-sub {
    color: var(--text-muted);
    font-size: 0.95rem;
    margin-top: 0.35rem;
    margin-bottom: 0.8rem;
}

.pill-row {
    display: flex;
    flex-wrap: wrap;
    gap: 0.5rem;
}

.cyber-pill {
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.74rem;
    padding: 0.28rem 0.65rem;
    border-radius: 999px;
    background: rgba(34, 211, 238, 0.09);
    border: 1px solid rgba(34, 211, 238, 0.28);
    color: #bae6fd;
}

.verdict-card {
    border-radius: 12px;
    padding: 1.15rem 1.35rem;
    margin: 0.75rem 0 1rem 0;
    border: 1px solid;
}

.verdict-allow {
    background: rgba(16, 185, 129, 0.10);
    border-color: rgba(16, 185, 129, 0.45);
}

.verdict-review {
    background: rgba(245, 158, 11, 0.10);
    border-color: rgba(245, 158, 11, 0.45);
}

.verdict-block {
    background: rgba(239, 68, 68, 0.11);
    border-color: rgba(239, 68, 68, 0.48);
}

.verdict-label {
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.78rem;
    letter-spacing: 0.12em;
    text-transform: uppercase;
    opacity: 0.9;
}

.verdict-action {
    font-family: 'JetBrains Mono', monospace;
    font-size: 1.65rem;
    font-weight: 700;
    margin: 0.15rem 0;
}

.kpi-card {
    background: var(--bg-card);
    border: 1px solid var(--border-cyber);
    border-radius: 12px;
    padding: 0.9rem 1.05rem;
    height: 100%;
}

.kpi-title {
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.72rem;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--text-muted);
}

.kpi-value {
    font-family: 'JetBrains Mono', monospace;
    font-size: 1.45rem;
    font-weight: 700;
    color: #f8fafc;
    margin-top: 0.25rem;
}

.kpi-sub {
    font-size: 0.78rem;
    color: var(--text-muted);
    margin-top: 0.2rem;
}

.rule-row {
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 0.55rem 0.85rem;
    margin-bottom: 0.45rem;
    border-radius: 8px;
    background: var(--bg-card);
    border: 1px solid rgba(148, 163, 184, 0.16);
    font-size: 0.88rem;
}

.badge-pass {
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.72rem;
    padding: 0.18rem 0.55rem;
    border-radius: 6px;
    background: rgba(16, 185, 129, 0.15);
    color: #34d399;
    border: 1px solid rgba(16, 185, 129, 0.35);
}

.badge-flag {
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.72rem;
    padding: 0.18rem 0.55rem;
    border-radius: 6px;
    background: rgba(239, 68, 68, 0.16);
    color: #f87171;
    border: 1px solid rgba(239, 68, 68, 0.4);
}

.hex-box {
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.76rem;
    line-height: 1.45;
    background: #04070f;
    border: 1px solid var(--border-cyber);
    border-radius: 10px;
    padding: 0.85rem 1rem;
    color: #7dd3fc;
    overflow-x: auto;
    white-space: pre;
}

.mono-note {
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.8rem;
    color: #94a3b8;
}
</style>
""",
    unsafe_allow_html=True,
)

model, meta = load_artifacts()
dataset_df = load_dataset_summary()
default_threshold = float(meta["threshold"])

with st.sidebar:
    st.markdown("### ⚙️ Engine Telemetry")
    st.markdown(
        f"""
<div class="kpi-card" style="margin-bottom:0.8rem;">
  <div class="kpi-title">Active Classifier</div>
  <div class="kpi-value" style="font-size:1.1rem;">{meta['model_name']}</div>
  <div class="kpi-sub">Saved threshold: <code>{default_threshold:.2f}</code> · {len(meta['features'])} features</div>
</div>
""",
        unsafe_allow_html=True,
    )

    active_threshold = st.slider(
        "Decision Threshold",
        min_value=0.05,
        max_value=0.95,
        value=default_threshold,
        step=0.01,
        help="Default comes from cost-sensitive validation tuning in gifguard_metadata.json.",
    )

    if dataset_df is not None:
        benign_cnt = int((dataset_df["label"] == 0).sum())
        susp_cnt = int((dataset_df["label"] == 1).sum())
        grp_cnt = int(dataset_df["source_group"].nunique())
        st.markdown("### 📊 Training Corpus")
        c1, c2 = st.columns(2)
        c1.metric("Benign", benign_cnt)
        c2.metric("Synthetic", susp_cnt)
        st.caption(f"{len(dataset_df)} total vectors across {grp_cnt} source GIF groups.")

    st.markdown("### 🛡️ Static Rule Matrix")
    st.caption(
        "Checks GIF87a/89a header, `0x3B` trailer presence, trailing bytes, "
        "malformed/unknown blocks, `MZ` markers, and script-like strings."
    )
    st.info(meta.get("warning", "Educational structural screening prototype only."))

st.markdown(
    f"""
<div class="cyber-hero">
  <div class="cyber-kicker">GIFGUARD AI // STATIC BINARY &amp; STRUCTURE INSPECTOR</div>
  <h1 class="cyber-title">🛡️ GIF Malware &amp; Structural Anomaly Console</h1>
  <div class="cyber-sub">
    Zero-execution static parser + ML risk scoring for <code>GIF87a</code> / <code>GIF89a</code> payloads, trailing-data injection, and embedded marker signatures.
  </div>
  <div class="pill-row">
    <span class="cyber-pill">MODEL: {meta['model_name'].upper()}</span>
    <span class="cyber-pill">THRESHOLD: {active_threshold:.2f}</span>
    <span class="cyber-pill">FEATURES: {len(meta['features'])}</span>
    <span class="cyber-pill">EXECUTION: SANDBOXED STATIC READ</span>
  </div>
</div>
""",
    unsafe_allow_html=True,
)

in_col1, in_col2 = st.columns([1.35, 1.0], gap="large")
with in_col1:
    upload = st.file_uploader(
        "Upload target GIF for static inspection",
        type=["gif"],
        help="File bytes are inspected statically and never executed.",
    )

with in_col2:
    samples = list_sample_files()
    sample_choices = ["— Select a local dataset sample —"] + list(samples.keys())
    selected_sample = st.selectbox(
        "Or inspect a built-in dataset sample",
        options=sample_choices,
        index=0,
    )

target_bytes = None
target_name = None
target_source = None

if upload is not None:
    target_bytes = upload.getvalue()
    target_name = upload.name
    target_source = "Uploaded File"
elif selected_sample != "— Select a local dataset sample —":
    sample_path = samples[selected_sample]
    target_bytes = sample_path.read_bytes()
    target_name = sample_path.name
    target_source = "Dataset Sample"

if target_bytes is not None:
    with tempfile.NamedTemporaryFile(suffix=".gif", delete=False) as f:
        f.write(target_bytes)
        tmp = Path(f.name)

    try:
        row = extract_upload_features(tmp, target_name)
        parsed = parse_blocks(target_bytes)
        X = pd.DataFrame([row])[meta["features"]]
        prob = float(model.predict_proba(X)[0, 1])
        reasons = rule_check(row)
        action = hybrid_decision(prob, reasons, active_threshold)

        sha256_hex = hashlib.sha256(target_bytes).hexdigest()
        off = parsed["trailer_offset"]
        trailing_bytes = target_bytes[off + 1 :] if off >= 0 else b""
        pre_trailer = target_bytes[: off + 1] if off >= 0 else target_bytes
        mz_in_trailing = b"MZ" in trailing_bytes
        mz_in_body = b"MZ" in pre_trailer

        verdict_cls = f"verdict-{action}"
        verdict_color = {
            "allow": "#34d399",
            "review": "#fbbf24",
            "block": "#f87171",
        }[action]
        verdict_desc = {
            "allow": "No severe structural indicators and model risk below review threshold.",
            "review": "Moderate risk score or structural warning requires analyst inspection.",
            "block": "High ML risk score or severe deterministic indicator triggered.",
        }[action]

        st.markdown(
            f"""
<div class="verdict-card {verdict_cls}">
  <div class="verdict-label">HYBRID POLICY VERDICT · {target_source.upper()}</div>
  <div class="verdict-action" style="color:{verdict_color};">{action.upper()} &nbsp;|&nbsp; ML RISK {prob:.1%}</div>
  <div style="color:#cbd5e1;font-size:0.9rem;">{verdict_desc}</div>
  <div class="mono-note" style="margin-top:0.45rem;">
    FILE: {html.escape(target_name)} &nbsp;·&nbsp; SHA-256: {sha256_hex[:24]}... &nbsp;·&nbsp; HEADER: {html.escape(str(row['header_version']))}
  </div>
</div>
""",
            unsafe_allow_html=True,
        )

        st.progress(min(max(prob, 0.0), 1.0), text=f"Model Suspicious Probability: {prob:.2%} (Decision Threshold: {active_threshold:.2%})")

        k1, k2, k3, k4 = st.columns(4)
        k1.markdown(
            f"""
<div class="kpi-card">
  <div class="kpi-title">ML Risk Score</div>
  <div class="kpi-value">{prob:.1%}</div>
  <div class="kpi-sub">Class: {"Suspicious" if prob >= active_threshold else "Benign"} @ {active_threshold:.2f}</div>
</div>""",
            unsafe_allow_html=True,
        )
        k2.markdown(
            f"""
<div class="kpi-card">
  <div class="kpi-title">Trailing Payload</div>
  <div class="kpi-value">{row['trailing_data_bytes']:,} B</div>
  <div class="kpi-sub">Trailer 0x3B @ {off if off >= 0 else 'N/A'}</div>
</div>""",
            unsafe_allow_html=True,
        )
        k3.markdown(
            f"""
<div class="kpi-card">
  <div class="kpi-title">Shannon Entropy</div>
  <div class="kpi-value">{row['entropy']:.3f}</div>
  <div class="kpi-sub">Trailing entropy: {row['trailing_entropy']:.3f}</div>
</div>""",
            unsafe_allow_html=True,
        )
        k4.markdown(
            f"""
<div class="kpi-card">
  <div class="kpi-title">GIF Geometry</div>
  <div class="kpi-value">{row['width']}×{row['height']}</div>
  <div class="kpi-sub">{row['frame_count']} frames · {row['file_size']:,} bytes</div>
</div>""",
            unsafe_allow_html=True,
        )

        tab1, tab2, tab3 = st.tabs(
            ["🛡️ Threat & Rule Checks", "🧬 Binary & Hex Inspector", "📐 Feature Telemetry"]
        )

        with tab1:
            c_left, c_right = st.columns([1.25, 1.0], gap="large")
            with c_left:
                st.subheader("Deterministic Rule Matrix")
                checks = [
                    ("GIF87a / GIF89a Signature", row["valid_gif_signature"] == 1, f"Header: {row['header_version']}"),
                    ("GIF Trailer (0x3B) Present", row["trailer_found"] == 1, f"Offset: {off}" if off >= 0 else "Missing"),
                    ("Zero Trailing Bytes After 0x3B", row["trailing_data_bytes"] == 0, f"{row['trailing_data_bytes']} bytes trailing"),
                    ("Valid Block Framing", row["malformed_block"] == 0, "No truncated/malformed blocks" if row["malformed_block"] == 0 else "Malformed block detected"),
                    ("Known GIF Block Markers Only", row["unknown_block_count"] == 0, f"Unknown blocks: {row['unknown_block_count']}"),
                    ("No Script-Like Signatures", row["has_script_like_string"] == 0, "Clean" if row["has_script_like_string"] == 0 else "<script / javascript: / <?php found"),
                    ("No MZ Byte Sequence", row["has_mz_signature"] == 0, "Clean" if row["has_mz_signature"] == 0 else ("In trailing data" if mz_in_trailing else "In compressed image stream")),
                ]
                for label, passed, detail in checks:
                    badge = '<span class="badge-pass">PASS</span>' if passed else '<span class="badge-flag">FLAGGED</span>'
                    st.markdown(
                        f"""
<div class="rule-row">
  <div><strong>{label}</strong><br><span class="mono-note">{detail}</span></div>
  <div>{badge}</div>
</div>""",
                        unsafe_allow_html=True,
                    )

            with c_right:
                st.subheader("Active Findings Summary")
                if reasons:
                    for r in reasons:
                        st.error(f"• {r}")
                else:
                    st.success("All deterministic structural checks passed.")

                if row["has_mz_signature"] == 1 and mz_in_body and not mz_in_trailing:
                    st.info(
                        "Diagnostic note: `MZ` (0x4D 0x5A) appeared inside the compressed GIF image body rather than trailing bytes. "
                        "In larger compressed GIFs, random 2-byte `MZ` sequences occur naturally in LZW streams."
                    )

                st.subheader("File Digest")
                st.code(f"SHA-256: {sha256_hex}\nSize:    {len(target_bytes):,} bytes", language="text")

        with tab2:
            b1, b2 = st.columns([1.4, 1.0], gap="large")
            with b1:
                st.subheader("Header Bytes (Offset 0x000000)")
                st.markdown(f'<div class="hex-box">{hex_ascii_dump(target_bytes, 96, 0)}</div>', unsafe_allow_html=True)

                st.subheader("Post-Trailer Bytes (After 0x3B)")
                if trailing_bytes:
                    st.markdown(
                        f'<div class="hex-box">{hex_ascii_dump(trailing_bytes, 160, off + 1)}</div>',
                        unsafe_allow_html=True,
                    )
                else:
                    st.success("No bytes present after GIF trailer (`0x3B`).")

            with b2:
                st.subheader("Static Image Metadata & Preview")
                st.image(target_bytes, caption=f"{target_name} ({row['width']}×{row['height']}, {row['frame_count']} frames)")
                st.json(
                    {
                        "header_version": row["header_version"],
                        "global_color_table_bytes": row["global_color_table_size"],
                        "comment_extension_bytes": row["comment_extension_bytes"],
                        "application_extension_bytes": row["application_extension_bytes"],
                        "min_frame_delay_ms": round(row["min_frame_delay_ms"], 2),
                        "mean_frame_delay_ms": round(row["mean_frame_delay_ms"], 2),
                        "max_frame_delay_ms": round(row["max_frame_delay_ms"], 2),
                        "size_to_dimension_ratio": round(row["size_to_dimension_ratio"], 3),
                    }
                )

        with tab3:
            st.subheader("Extracted Model Feature Vector")
            feat_df = pd.DataFrame(
                [
                    {
                        "Feature": k,
                        "Type": "Categorical" if k in meta.get("categorical_features", []) else "Numeric",
                        "Value": f"{row[k]:.4f}" if isinstance(row[k], float) else str(row[k]),
                    }
                    for k in meta["features"]
                ]
            )
            st.dataframe(feat_df, width="stretch", hide_index=True)

    except Exception as e:
        st.error(f"Could not analyze file: {e}")
    finally:
        tmp.unlink(missing_ok=True)
else:
    st.markdown(
        """
<div class="kpi-card" style="text-align:center; padding:1.6rem;">
  <div class="kpi-title">AWAITING INPUT STREAM</div>
  <div style="font-size:1.05rem; color:#e2e8f0; margin-top:0.4rem;">
    Upload a <code>.gif</code> file on the left or pick a dataset sample on the right to inspect its structure and ML risk score.
  </div>
</div>
""",
        unsafe_allow_html=True,
    )

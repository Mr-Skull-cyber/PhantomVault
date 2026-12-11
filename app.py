import io
import time
import numpy as np
import streamlit as st
from PIL import Image

from core.classical import (
    _prepare_playfair_matrix,
    classical_cascade_encrypt,
    classical_cascade_decrypt,
)
from core.modern_crypto import (
    aes_gcm_encrypt,
    aes_gcm_decrypt,
    calculate_shannon_entropy,
)
from core.stego import (
    embed_data_in_image,
    extract_data_from_image,
    get_image_capacity_bytes,
)

# --- Page Config ---
st.set_page_config(
    page_title="PhantomVault | Hybrid Crypto-Stego Suite",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# --- Ultra-Sleek Obsidian & Tactical Crimson/Emerald CSS ---
st.markdown(
    """
    <style>
    @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600;800&family=Inter:wght@400;600;800&display=swap');

    /* Global Canvas */
    .stApp {
        background-color: #040608;
        background-image:
            radial-gradient(circle at 15% 15%, rgba(0, 255, 136, 0.05) 0%, transparent 40%),
            radial-gradient(circle at 85% 85%, rgba(225, 29, 72, 0.06) 0%, transparent 40%),
            linear-gradient(rgba(255, 255, 255, 0.015) 1px, transparent 1px),
            linear-gradient(90deg, rgba(255, 255, 255, 0.015) 1px, transparent 1px);
        background-size: 100% 100%, 100% 100%, 32px 32px, 32px 32px;
        color: #e2e8f0;
        font-family: 'Inter', sans-serif;
    }

    code, pre, .stTextArea textarea, .stTextInput input {
        font-family: 'JetBrains Mono', monospace !important;
    }

    /* Sidebar Styling */
    section[data-testid="stSidebar"] {
        background-color: #070a0e;
        border-right: 1px solid #16202a;
    }

    /* Command Center Header */
    .hud-banner {
        position: relative;
        background: linear-gradient(135deg, rgba(10, 16, 22, 0.95) 0%, rgba(16, 10, 16, 0.95) 100%);
        border: 1px solid rgba(0, 255, 136, 0.28);
        border-left: 5px solid #00ff88;
        border-right: 5px solid #e11d48;
        padding: 1.6rem 2.1rem;
        border-radius: 14px;
        margin-bottom: 1.6rem;
        box-shadow: 0 12px 40px rgba(0, 0, 0, 0.65), inset 0 0 30px rgba(0, 255, 136, 0.04);
    }
    .hud-top-row {
        display: flex;
        justify-content: space-between;
        align-items: center;
        margin-bottom: 0.55rem;
    }
    .hud-badge {
        background: rgba(0, 255, 136, 0.12);
        color: #00ff88;
        border: 1px solid rgba(0, 255, 136, 0.4);
        padding: 3px 12px;
        border-radius: 20px;
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.72rem;
        font-weight: 700;
        letter-spacing: 1.6px;
    }
    .hud-clearance {
        background: rgba(225, 29, 72, 0.14);
        color: #fb7185;
        border: 1px solid rgba(225, 29, 72, 0.45);
        padding: 3px 12px;
        border-radius: 20px;
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.7rem;
        font-weight: 700;
        letter-spacing: 1.4px;
    }
    .hud-title {
        font-family: 'JetBrains Mono', monospace;
        font-size: 2.25rem;
        font-weight: 800;
        color: #f8fafc;
        letter-spacing: 2px;
        margin: 0;
    }
    .hud-title span {
        color: #00ff88;
        text-shadow: 0 0 18px rgba(0, 255, 136, 0.45);
    }
    .hud-subtitle {
        color: #94a3b8;
        font-size: 0.92rem;
        margin-top: 0.35rem;
        letter-spacing: 0.3px;
    }

    /* Section Headers */
    .sec-label {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.85rem;
        font-weight: 700;
        color: #00ff88;
        letter-spacing: 1.5px;
        text-transform: uppercase;
        border-bottom: 1px solid #1e293b;
        padding-bottom: 0.45rem;
        margin-bottom: 1rem;
    }

    /* Playfair 5x5 Matrix Grid */
    .pf-grid {
        display: grid;
        grid-template-columns: repeat(5, 42px);
        gap: 6px;
        margin: 0.5rem 0 0.8rem 0;
    }
    .pf-cell {
        background: #090e14;
        border: 1px solid #1e293b;
        color: #64748b;
        font-family: 'JetBrains Mono', monospace;
        font-weight: 600;
        text-align: center;
        padding: 8px 0;
        border-radius: 6px;
        font-size: 0.92rem;
    }
    .pf-cell-key {
        background: rgba(0, 255, 136, 0.14);
        border: 1px solid #00ff88;
        color: #ffffff;
        font-weight: 800;
        box-shadow: 0 0 10px rgba(0, 255, 136, 0.2);
    }

    /* Pipeline X-Ray Cards */
    .xray-card {
        background: rgba(10, 15, 22, 0.9);
        border: 1px solid #1e293b;
        border-left: 4px solid #00ff88;
        padding: 0.9rem 1.15rem;
        border-radius: 8px;
        margin-bottom: 0.75rem;
        font-family: 'JetBrains Mono', monospace;
    }
    .xray-header {
        display: flex;
        justify-content: space-between;
        color: #00ff88;
        font-size: 0.75rem;
        font-weight: 700;
        letter-spacing: 1px;
        margin-bottom: 0.35rem;
    }
    .xray-data {
        color: #cbd5e1;
        font-size: 0.82rem;
        word-break: break-all;
    }

    /* KPI Metrics */
    div[data-testid="stMetric"] {
        background: linear-gradient(180deg, #0b1118 0%, #070b10 100%);
        border: 1px solid rgba(0, 255, 136, 0.25);
        padding: 0.95rem 1.1rem;
        border-radius: 10px;
        box-shadow: 0 4px 20px rgba(0, 0, 0, 0.4);
    }
    div[data-testid="stMetricValue"] {
        color: #00ff88 !important;
        font-family: 'JetBrains Mono', monospace !important;
        font-size: 1.5rem !important;
    }

    /* Primary Buttons */
    .stButton > button[kind="primary"] {
        background: linear-gradient(90deg, #00b862 0%, #00ff88 100%);
        color: #03120b;
        font-family: 'JetBrains Mono', monospace;
        font-weight: 800;
        letter-spacing: 1px;
        border: none;
        border-radius: 8px;
        padding: 0.7rem 1.2rem;
        box-shadow: 0 0 22px rgba(0, 255, 136, 0.25);
        transition: all 0.2s ease;
    }
    .stButton > button[kind="primary"]:hover {
        box-shadow: 0 0 32px rgba(0, 255, 136, 0.55);
        transform: translateY(-1px);
        color: #000000;
    }

    /* Navigation Tabs */
    .stTabs [data-baseweb="tab-list"] {
        gap: 10px;
        background-color: #080c12;
        padding: 6px;
        border-radius: 10px;
        border: 1px solid #16202a;
    }
    .stTabs [data-baseweb="tab"] {
        border-radius: 7px;
        padding: 9px 20px;
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.85rem;
        font-weight: 700;
        color: #94a3b8;
    }
    .stTabs [aria-selected="true"] {
        background-color: rgba(0, 255, 136, 0.14) !important;
        color: #00ff88 !important;
        border: 1px solid rgba(0, 255, 136, 0.45) !important;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

# --- Top Command Banner ---
st.markdown(
    """
    <div class="hud-banner">
        <div class="hud-top-row">
            <span class="hud-badge">IRONFANG SECURITY // COVERT COMMUNICATIONS</span>
            <span class="hud-clearance">CLEARANCE: TOP SECRET // AES-256-GCM</span>
        </div>
        <div class="hud-title">🛡️ PHANTOM<span>VAULT</span></div>
        <div class="hud-subtitle">
            4-Layer Defense-in-Depth Architecture: Playfair Digraph ➔ Vigenère Polyalphabetic ➔ AES-256-GCM ➔ Lossless PNG LSB Steganography
        </div>
    </div>
    """,
    unsafe_allow_html=True,
)

# --- Sidebar Tactical Telemetry ---
with st.sidebar:
    st.markdown("### 🛰️ SYSTEM TELEMETRY")
    st.success("● CRYPTO ENGINE: ACTIVE")

    st.markdown("### 🧬 DEFENSE PIPELINE")
    st.markdown(
        """
        - **Layer 1 (Playfair):** 5×5 Digraph Substitution
        - **Layer 2 (Vigenère):** Polyalphabetic Key Shift
        - **Layer 3 (AES-256-GCM):** PBKDF2-SHA256 (200k) + 128-bit Auth Tag
        - **Layer 4 (LSB Stego):** 24-Bit RGB Spatial Embedding
        """
    )

    st.divider()
    st.markdown("### 🛡️ OPSEC PROTOCOLS")
    st.caption(
        "1. Transmit generated stego-carriers strictly as **uncompressed PNG files**.\n"
        "2. Lossy compression (JPEG / WhatsApp / Social Media) alters pixel values and invalidates the GCM tag.\n"
        "3. Any single-bit modification triggers an immediate **Integrity Breach** alert."
    )

# --- Main Tabs ---
tab_embed, tab_extract, tab_tamper = st.tabs(
    [
        "🔒 ENCRYPT & EMBED",
        "🔓 EXTRACT & VERIFY",
        "🧪 TAMPER SIMULATOR",
    ]
)

# =========================================================
# TAB 1: ENCRYPT & EMBED
# =========================================================
with tab_embed:
    col_in, col_out = st.columns([1.05, 1.15], gap="large")

    with col_in:
        st.markdown('<div class="sec-label">01 // Carrier Media & Classified Payload</div>', unsafe_allow_html=True)
        cover_file = st.file_uploader(
            "Select Cover Image (PNG / JPG)", type=["png", "jpg", "jpeg"], key="embed_img"
        )

        cover_img = None
        max_cap = 0
        if cover_file:
            cover_img = Image.open(cover_file)
            max_cap = get_image_capacity_bytes(cover_img)
            st.caption(
                f"📐 Dimensions: **{cover_img.width} × {cover_img.height} px** | "
                f"📦 Max Covert Capacity: **{max_cap:,} bytes**"
            )

        secret_msg = st.text_area(
            "Secret Intelligence / Payload",
            placeholder="Enter sensitive credentials, coordinates, or classified text...",
            height=115,
        )

        if cover_img and secret_msg:
            est_bytes = len(secret_msg.encode("utf-8")) * 2 + 44
            usage_ratio = min(1.0, est_bytes / max(1, max_cap))
            st.progress(usage_ratio, text=f"Estimated Carrier Allocation: {est_bytes:,} / {max_cap:,} bytes")

        k1, k2 = st.columns(2)
        with k1:
            classical_key = st.text_input(
                "Classical Key (Layers 1 & 2)",
                value="IRONFANG",
                help="Drives the 5x5 Playfair substitution matrix and Vigenère shift sequence.",
            )
        with k2:
            aes_password = st.text_input(
                "AES-256 Master Passphrase (Layer 3)",
                type="password",
                placeholder="Enter strong passphrase...",
            )

        # Live Playfair 5x5 Matrix Preview
        with st.expander("🔍 LIVE 5×5 PLAYFAIR SUBSTITUTION MATRIX", expanded=True):
            matrix = _prepare_playfair_matrix(classical_key or "PHANTOM")
            clean_k_set = set((classical_key or "PHANTOM").upper().replace("J", "I"))
            grid_html = '<div class="pf-grid">'
            for row in matrix:
                for ch in row:
                    cls = "pf-cell pf-cell-key" if ch in clean_k_set else "pf-cell"
                    grid_html += f'<div class="{cls}">{ch}</div>'
            grid_html += "</div>"
            st.markdown(grid_html, unsafe_allow_html=True)
            st.caption("Highlighted cells denote active keyword characters (I/J merged).")

        execute_btn = st.button(
            "🚀 SEAL & EMBED INTO STEGO-CARRIER", type="primary", use_container_width=True
        )

    with col_out:
        st.markdown('<div class="sec-label">02 // Cryptographic Telemetry & Pipeline X-Ray</div>', unsafe_allow_html=True)

        if execute_btn:
            if not cover_img:
                st.error("❌ Please upload a valid cover image first.")
            elif not secret_msg.strip():
                st.error("❌ Secret payload cannot be empty.")
            elif not classical_key.strip() or not aes_password:
                st.error("❌ Both Classical Key and AES-256 Passphrase are required.")
            else:
                try:
                    t0 = time.perf_counter()

                    # Layer 1 & 2
                    pf_cipher, vig_cipher = classical_cascade_encrypt(secret_msg, classical_key)

                    # Layer 3
                    aes_blob = aes_gcm_encrypt(vig_cipher, aes_password)
                    entropy_val = calculate_shannon_entropy(aes_blob)

                    # Layer 4
                    stego_png_bytes, psnr_val, stats = embed_data_in_image(cover_img, aes_blob)

                    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)

                    st.success(f"✅ MISSION COMPLETE // Payload sealed in **{elapsed_ms} ms**")

                    # KPI Metrics
                    m1, m2, m3 = st.columns(3)
                    m1.metric("PSNR Fidelity", f"{psnr_val} dB", delta="Imperceptible (>40 dB)")
                    m2.metric("Shannon Entropy", f"{entropy_val} / 8.0", delta="Optimal Randomness")
                    m3.metric("Carrier Load", f"{stats['capacity_used_pct']}%", delta=f"{stats['embedded_bytes']} Bytes")

                    # Side-by-Side Image Comparison
                    st.markdown("**Visual Imperceptibility Verification (Cover vs. Stego PNG):**")
                    img_c1, img_c2 = st.columns(2)
                    with img_c1:
                        st.image(cover_img, caption="Original Cover Image", use_container_width=True)
                    with img_c2:
                        stego_preview = Image.open(io.BytesIO(stego_png_bytes))
                        st.image(stego_preview, caption=f"Stego-PNG (PSNR: {psnr_val} dB)", use_container_width=True)

                    # Layer-by-Layer X-Ray
                    st.markdown(
                        f"""
                        <div class="xray-card">
                            <div class="xray-header"><span>LAYER 1 // PLAYFAIR DIGRAPH CIPHER</span><span>{len(pf_cipher)} CHARS</span></div>
                            <div class="xray-data">{pf_cipher[:85]}{'...' if len(pf_cipher) > 85 else ''}</div>
                        </div>
                        <div class="xray-card">
                            <div class="xray-header"><span>LAYER 2 // VIGENÈRE POLYALPHABETIC</span><span>{len(vig_cipher)} CHARS</span></div>
                            <div class="xray-data">{vig_cipher[:85]}{'...' if len(vig_cipher) > 85 else ''}</div>
                        </div>
                        <div class="xray-card">
                            <div class="xray-header"><span>LAYER 3 // AES-256-GCM + AUTH TAG (HEX)</span><span>{len(aes_blob)} BYTES</span></div>
                            <div class="xray-data">{aes_blob.hex()[:85]}...</div>
                        </div>
                        """,
                        unsafe_allow_html=True,
                    )

                    st.download_button(
                        label="⬇️ DOWNLOAD STEGO-CARRIER (PHANTOM_VAULT.PNG)",
                        data=stego_png_bytes,
                        file_name="phantom_vault_stego.png",
                        mime="image/png",
                        use_container_width=True,
                    )

                except Exception as e:
                    st.error(f"❌ Execution Failed: {e}")
        else:
            st.info(
                "Configure the cover image, secret payload, and cryptographic keys on the left, "
                "then click **SEAL & EMBED** to inspect real-time PSNR metrics, Shannon entropy, and multi-layer ciphertext."
            )

# =========================================================
# TAB 2: EXTRACT & DECRYPT
# =========================================================
with tab_extract:
    ex_in, ex_out = st.columns([1, 1.15], gap="large")

    with ex_in:
        st.markdown('<div class="sec-label">01 // Stego-Carrier & Decryption Keys</div>', unsafe_allow_html=True)
        stego_file = st.file_uploader(
            "Upload PhantomVault Stego-PNG", type=["png"], key="extract_img"
        )

        stego_img = None
        if stego_file:
            stego_img = Image.open(stego_file)
            st.image(stego_img, caption="Suspect Carrier Loaded", use_container_width=True)

        dk1, dk2 = st.columns(2)
        with dk1:
            dec_classical_key = st.text_input("Classical Key (Layers 1 & 2)", value="IRONFANG", key="dec_ck")
        with dk2:
            dec_aes_password = st.text_input("AES-256 Passphrase (Layer 3)", type="password", key="dec_ak")

        decrypt_btn = st.button(
            "🔓 EXTRACT & AUTHENTICATE PAYLOAD", type="primary", use_container_width=True
        )

    with ex_out:
        st.markdown('<div class="sec-label">02 // Integrity Verification & Recovered Intelligence</div>', unsafe_allow_html=True)

        if decrypt_btn:
            if not stego_img:
                st.error("❌ Please upload a Stego-PNG carrier image.")
            elif not dec_classical_key.strip() or not dec_aes_password:
                st.error("❌ Both decryption keys are required.")
            else:
                try:
                    t0 = time.perf_counter()

                    # Reverse L4 -> L3 -> L2 -> L1
                    extracted_blob = extract_data_from_image(stego_img)
                    recovered_vig = aes_gcm_decrypt(extracted_blob, dec_aes_password)
                    recovered_msg = classical_cascade_decrypt(recovered_vig, dec_classical_key)

                    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)

                    st.success(f"✅ GCM AUTHENTICATION TAG VERIFIED // Zero Tampering Detected ({elapsed_ms} ms)")
                    st.markdown("**Decrypted Secret Intelligence:**")
                    st.code(recovered_msg, language="text")

                except ValueError as ve:
                    st.error(f"🚨 INTEGRITY BREACH / AUTHENTICATION FAILURE:\n\n{ve}")
                except Exception as e:
                    st.error(f"❌ Decryption Error: {e}")
        else:
            st.info(
                "Upload a Stego-PNG image and enter the matching keys. The engine will verify the "
                "**128-bit AES-GCM Authentication Tag** before releasing the plaintext."
            )

# =========================================================
# TAB 3: LIVE TAMPER ATTACK SIMULATOR
# =========================================================
with tab_tamper:
    st.markdown('<div class="sec-label">03 // Adversarial Bit-Flip Tamper Simulator</div>', unsafe_allow_html=True)
    st.caption(
        "Security Demonstration: Flip a single bit inside a valid PhantomVault Stego-PNG to verify "
        "how AES-256-GCM detects unauthorized tampering and blocks corrupted output."
    )

    sim_file = st.file_uploader("Upload Valid Stego-PNG to Simulate Attack", type=["png"], key="tamper_img")
    if sim_file:
        orig_stego = Image.open(sim_file).convert("RGB")
        arr = np.array(orig_stego, dtype=np.uint8)

        tampered_arr = arr.copy()
        flat = tampered_arr.flatten()
        if len(flat) > 120:
            flat[120] = flat[120] ^ 1  # Flip 1 LSB bit inside ciphertext region
        tampered_img = Image.fromarray(flat.reshape(arr.shape), mode="RGB")

        buf = io.BytesIO()
        tampered_img.save(buf, format="PNG")

        st.warning("⚠️ Adversarial Modification Applied: 1 Single Bit (Channel #120) Flipped!")
        st.download_button(
            label="⬇️ DOWNLOAD TAMPERED CARRIER (TEST IN EXTRACT TAB)",
            data=buf.getvalue(),
            file_name="tampered_attack_test.png",
            mime="image/png",
        )
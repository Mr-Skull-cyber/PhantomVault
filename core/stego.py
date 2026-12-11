import io
import math
import struct
import numpy as np
from PIL import Image


MAGIC_HEADER = b"PVLT"  # 4-byte signature to verify PhantomVault payload


def _bytes_to_bits(data: bytes) -> list[int]:
    bits = []
    for byte in data:
        for i in range(7, -1, -1):
            bits.append((byte >> i) & 1)
    return bits


def _bits_to_bytes(bits: list[int]) -> bytes:
    out = bytearray()
    for i in range(0, len(bits), 8):
        byte = 0
        for bit in bits[i : i + 8]:
            byte = (byte << 1) | bit
        out.append(byte)
    return bytes(out)


def get_image_capacity_bytes(image: Image.Image) -> int:
    """Image mein maximum kitne bytes chupaye ja sakte hain (3 bits per pixel)."""
    rgb_img = image.convert("RGB")
    width, height = rgb_img.size
    total_bits = width * height * 3
    # 8 bytes overhead (4-byte MAGIC_HEADER + 4-byte payload length)
    return max(0, (total_bits // 8) - 8)


def embed_data_in_image(cover_image: Image.Image, payload: bytes) -> tuple[bytes, float, dict]:
    """
    Encrypted payload ko cover image ke RGB pixels ki Least Significant Bits (LSB) mein chupata hai.
    Returns: (stego_png_bytes, psnr_value, stats_dict)
    """
    rgb_img = cover_image.convert("RGB")
    orig_array = np.array(rgb_img, dtype=np.uint8)
    flat_pixels = orig_array.flatten()

    # Packet: [MAGIC_HEADER (4B)] + [PAYLOAD_LENGTH (4B big-endian)] + [PAYLOAD]
    packet = MAGIC_HEADER + struct.pack(">I", len(payload)) + payload
    bits = _bytes_to_bits(packet)

    if len(bits) > len(flat_pixels):
        max_bytes = (len(flat_pixels) // 8) - 8
        raise ValueError(
            f"Image choti hai! Is image mein max {max_bytes} bytes aa sakte hain, "
            f"jabke aap ka encrypted payload {len(payload)} bytes ka hai."
        )

    stego_flat = flat_pixels.copy()
    bits_array = np.array(bits, dtype=np.uint8)

    # Clear LSB (& 0xFE) and set payload bit (| bit)
    stego_flat[: len(bits_array)] = (stego_flat[: len(bits_array)] & 0xFE) | bits_array

    stego_array = stego_flat.reshape(orig_array.shape)
    psnr = calculate_psnr(orig_array, stego_array)

    stego_img = Image.fromarray(stego_array, mode="RGB")
    buf = io.BytesIO()
    stego_img.save(buf, format="PNG")

    stats = {
        "resolution": f"{rgb_img.width}x{rgb_img.height}",
        "total_capacity_bytes": (len(flat_pixels) // 8) - 8,
        "embedded_bytes": len(packet),
        "capacity_used_pct": round((len(bits) / len(flat_pixels)) * 100, 3),
        "psnr_db": psnr,
    }

    return buf.getvalue(), psnr, stats


def extract_data_from_image(stego_image: Image.Image) -> bytes:
    """Stego-image ke LSBs se hidden encrypted payload wapas nikalta hai."""
    rgb_img = stego_image.convert("RGB")
    flat_pixels = np.array(rgb_img, dtype=np.uint8).flatten()

    if len(flat_pixels) < 64:
        raise ValueError("Invalid image: Too small to contain hidden data.")

    # Pehle 64 bits (8 bytes) parh kar MAGIC_HEADER aur payload length check karein
    header_bits = (flat_pixels[:64] & 1).tolist()
    header_bytes = _bits_to_bytes(header_bits)

    magic = header_bytes[:4]
    if magic != MAGIC_HEADER:
        raise ValueError(
            "No PhantomVault payload detected! Yeh normal image hai ya isay JPEG mein compress kar diya gaya hai."
        )

    payload_length = struct.unpack(">I", header_bytes[4:8])[0]
    total_bits_needed = (8 + payload_length) * 8

    if total_bits_needed > len(flat_pixels) or payload_length == 0:
        raise ValueError("Corrupted stego-image: Header length mismatch.")

    payload_bits = (flat_pixels[64:total_bits_needed] & 1).tolist()
    return _bits_to_bytes(payload_bits)


def calculate_psnr(original: np.ndarray, stego: np.ndarray) -> float:
    """Peak Signal-to-Noise Ratio (PSNR in dB) calculate karta hai."""
    mse = np.mean((original.astype(np.float64) - stego.astype(np.float64)) ** 2)
    if mse == 0:
        return 99.99
    psnr = 20 * math.log10(255.0 / math.sqrt(mse))
    return round(psnr, 2)
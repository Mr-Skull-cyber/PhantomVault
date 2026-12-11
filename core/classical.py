import re


def _prepare_playfair_matrix(key: str) -> list[list[str]]:
    """5x5 Playfair grid banata hai (J ko I ke sath merge karke)."""
    clean_key = re.sub(r"[^A-Z]", "", key.upper()).replace("J", "I")
    alphabet = "ABCDEFGHIKLMNOPQRSTUVWXYZ"
    seen = set()
    matrix_chars = []

    for ch in clean_key + alphabet:
        if ch not in seen:
            seen.add(ch)
            matrix_chars.append(ch)

    return [matrix_chars[i : i + 5] for i in range(0, 25, 5)]


def _find_position(matrix: list[list[str]], char: str) -> tuple[int, int]:
    for r in range(5):
        for c in range(5):
            if matrix[r][c] == char:
                return r, c
    raise ValueError(f"Character {char} not found in Playfair matrix")


def _encode_bytes_to_playfair_alpha(data: bytes) -> str:
    """
    Har byte (0-255) ko 2 safe letters (A-P, jismein J nahi hai) mein encode karta hai.
    Is se Playfair mein J->I ka koi loss nahi hota.
    """
    safe_alphabet = "ABCDEFGHIKLMNOPQ"  # 16 letters (0-15), NO 'J' and NO 'X'
    chars = []
    for byte in data:
        high_nibble = (byte >> 4) & 0x0F
        low_nibble = byte & 0x0F
        chars.append(safe_alphabet[high_nibble])
        chars.append(safe_alphabet[low_nibble])
    return "".join(chars)


def _decode_playfair_alpha_to_bytes(alpha_text: str) -> bytes:
    """2 safe letters ko wapas original byte (0-255) mein convert karta hai."""
    safe_alphabet = "ABCDEFGHIKLMNOPQ"
    lookup = {ch: idx for idx, ch in enumerate(safe_alphabet)}

    out = bytearray()
    for i in range(0, len(alpha_text), 2):
        high = lookup[alpha_text[i]]
        low = lookup[alpha_text[i + 1]]
        out.append((high << 4) | low)
    return bytes(out)


def _prepare_digraphs(text: str) -> list[tuple[str, str]]:
    """Text ko 2-2 letters ke pairs mein todta hai aur duplicate pairs mein X dalta hai."""
    pairs = []
    i = 0
    while i < len(text):
        a = text[i]
        if i + 1 < len(text):
            b = text[i + 1]
            if a == b:
                pairs.append((a, "X"))
                i += 1
            else:
                pairs.append((a, b))
                i += 2
        else:
            pairs.append((a, "X"))
            i += 1
    return pairs


def playfair_encrypt(text: str, key: str) -> str:
    matrix = _prepare_playfair_matrix(key or "PHANTOM")
    pairs = _prepare_digraphs(text)
    result = []

    for a, b in pairs:
        r1, c1 = _find_position(matrix, a)
        r2, c2 = _find_position(matrix, b)

        if r1 == r2:
            result.append(matrix[r1][(c1 + 1) % 5])
            result.append(matrix[r2][(c2 + 1) % 5])
        elif c1 == c2:
            result.append(matrix[(r1 + 1) % 5][c1])
            result.append(matrix[(r2 + 1) % 5][c2])
        else:
            result.append(matrix[r1][c2])
            result.append(matrix[r2][c1])

    return "".join(result)


def playfair_decrypt(cipher_text: str, key: str) -> str:
    matrix = _prepare_playfair_matrix(key or "PHANTOM")
    clean = re.sub(r"[^A-Z]", "", cipher_text.upper())
    result = []

    for i in range(0, len(clean), 2):
        a, b = clean[i], clean[i + 1]
        r1, c1 = _find_position(matrix, a)
        r2, c2 = _find_position(matrix, b)

        if r1 == r2:
            result.append(matrix[r1][(c1 - 1) % 5])
            result.append(matrix[r2][(c2 - 1) % 5])
        elif c1 == c2:
            result.append(matrix[(r1 - 1) % 5][c1])
            result.append(matrix[(r2 - 1) % 5][c2])
        else:
            result.append(matrix[r1][c2])
            result.append(matrix[r2][c1])

    return "".join(result)


def vigenere_encrypt(text: str, key: str) -> str:
    clean_key = re.sub(r"[^A-Z]", "", key.upper()) or "VAULT"
    result = []
    for i, ch in enumerate(text):
        shift = ord(clean_key[i % len(clean_key)]) - ord("A")
        encrypted_char = chr(((ord(ch) - ord("A") + shift) % 26) + ord("A"))
        result.append(encrypted_char)
    return "".join(result)


def vigenere_decrypt(cipher_text: str, key: str) -> str:
    clean_key = re.sub(r"[^A-Z]", "", key.upper()) or "VAULT"
    result = []
    for i, ch in enumerate(cipher_text):
        shift = ord(clean_key[i % len(clean_key)]) - ord("A")
        decrypted_char = chr(((ord(ch) - ord("A") - shift) % 26) + ord("A"))
        result.append(decrypted_char)
    return "".join(result)


def classical_cascade_encrypt(plaintext: str, key: str) -> tuple[str, str]:
    """
    UTF-8 bytes ko 16-letter safe alphabet (no J, no X) mein convert karke
    Playfair aur Vigenere apply karta hai — 100% lossless!
    """
    alpha_encoded = _encode_bytes_to_playfair_alpha(plaintext.encode("utf-8"))
    pf_out = playfair_encrypt(alpha_encoded, key)
    vig_out = vigenere_encrypt(pf_out, key)
    return pf_out, vig_out


def classical_cascade_decrypt(cipher_text: str, key: str) -> str:
    """Vigenere aur Playfair ko reverse karke 100% exact original message wapas lata hai."""
    vig_rev = vigenere_decrypt(cipher_text, key)
    pf_rev = playfair_decrypt(vig_rev, key)

    # Kyunki hamare original data letters mein 'X' kabhi nahi hota, is liye har 'X' sirf Playfair ka filler hai!
    clean_alpha = pf_rev.replace("X", "")
    raw_bytes = _decode_playfair_alpha_to_bytes(clean_alpha)
    return raw_bytes.decode("utf-8")
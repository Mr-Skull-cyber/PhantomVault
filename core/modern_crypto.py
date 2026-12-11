import math
import os
from collections import Counter
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag


SALT_SIZE = 16       # 128-bit random salt
NONCE_SIZE = 12      # 96-bit standard GCM nonce
KEY_SIZE = 32        # 256-bit AES key
ITERATIONS = 200_000 # PBKDF2 iterations


def derive_key(password: str, salt: bytes) -> bytes:
    """PBKDF2-HMAC-SHA256 ke zariye password se 256-bit key banata hai."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))


def aes_gcm_encrypt(classical_cipher_text: str, password: str) -> bytes:
    """
    Vigenere se aane wale ciphertext ko AES-256-GCM se encrypt karta hai.
    Output packet format: [16-byte SALT] + [12-byte NONCE] + [CIPHERTEXT + 16-byte GCM TAG]
    """
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = derive_key(password, salt)

    aesgcm = AESGCM(key)
    ciphertext_with_tag = aesgcm.encrypt(
        nonce,
        classical_cipher_text.encode("utf-8"),
        associated_data=b"PhantomVault-v1",
    )

    return salt + nonce + ciphertext_with_tag


def aes_gcm_decrypt(encrypted_blob: bytes, password: str) -> str:
    """
    Packet se salt, nonce, aur ciphertext+tag nikal kar verify aur decrypt karta hai.
    Agar password galat ho ya image/data mein 1-bit tampering hui ho to ValueError raise karega.
    """
    if len(encrypted_blob) < SALT_SIZE + NONCE_SIZE + 16:
        raise ValueError("Corrupted payload: Packet size is too small.")

    salt = encrypted_blob[:SALT_SIZE]
    nonce = encrypted_blob[SALT_SIZE : SALT_SIZE + NONCE_SIZE]
    ciphertext_with_tag = encrypted_blob[SALT_SIZE + NONCE_SIZE :]

    key = derive_key(password, salt)
    aesgcm = AESGCM(key)

    try:
        decrypted_bytes = aesgcm.decrypt(
            nonce,
            ciphertext_with_tag,
            associated_data=b"PhantomVault-v1",
        )
        return decrypted_bytes.decode("utf-8")
    except InvalidTag:
        raise ValueError(
            "INTEGRITY ALERT: Wrong password OR Stego-image has been tampered with!"
        )


def calculate_shannon_entropy(data: bytes) -> float:
    """Ciphertext ki randomness (Shannon Entropy, max 8.0) calculate karta hai."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    entropy = -sum((count / length) * math.log2(count / length) for count in counts.values())
    return round(entropy, 4)
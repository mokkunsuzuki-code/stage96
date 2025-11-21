# crypto_utils.py
#
# Stage96 共通の暗号ユーティリティ
# - QKD鍵(final_key.bin)の読み込み
# - HKDFでAES鍵を導出
# - AES-GCMで暗号化・復号

import os
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

FINAL_KEY_FILE = Path("final_key.bin")


def load_final_key() -> bytes:
    """QKDで生成した final_key.bin を読み込む。"""
    if not FINAL_KEY_FILE.exists():
        raise FileNotFoundError(
            "final_key.bin が見つかりません。stage90 フォルダからコピーしてください。"
        )
    data = FINAL_KEY_FILE.read_bytes()
    if len(data) < 32:
        raise ValueError("final_key.bin が短すぎます（32バイト以上必要です）。")
    # 安定のため、先頭32バイトを使う
    return data[:32]


def derive_aes_key(final_key: bytes, client_nonce: bytes, server_nonce: bytes) -> bytes:
    """QKD鍵 + 2つのノンスから AES-256 鍵を作る。"""
    salt = client_nonce + server_nonce
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,              # AES-256
        salt=salt,
        info=b"STAGE96 AES key",
    )
    return hkdf.derive(final_key)


def aes_encrypt(aes_key: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    """AES-GCM で暗号化して (nonce, ciphertext) を返す。ciphertext 内にタグも含まれる。"""
    aesgcm = AESGCM(aes_key)
    nonce = os.urandom(12)  # GCM 推奨 12バイト
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    return nonce, ciphertext


def aes_decrypt(aes_key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    """AES-GCM で復号して平文を返す。認証に失敗すると例外が出る。"""
    aesgcm = AESGCM(aes_key)
    return aesgcm.decrypt(nonce, ciphertext, None)


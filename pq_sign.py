# pq_sign.py
# Stage96 用：Dilithium2 + SPHINCS+ ハイブリッド署名
# ※ Dilithium2 が使えない環境では SPHINCS+ 単独モードで安全に動作

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
from typing import Tuple

# --- Dilithium2 の読み込み（失敗しても動くようにする） ---
try:
    from pqcrypto.sign import dilithium2  # type: ignore
    HAVE_DILITHIUM = True
except Exception as e:  # ImportError など何でもキャッチ
    print("⚠️ pqcrypto.sign.dilithium2 を読み込めませんでした:", repr(e))
    print("   → Dilithium なしモード（SPHINCS+ 単独署名）で動作します。")
    dilithium2 = None  # type: ignore
    HAVE_DILITHIUM = False

# --- SPHINCS+（pyspx）---
# あなたの環境では shake256_128f ではなく shake_128f
import pyspx.shake_128f as sphincs


# 鍵ファイル
SERVER_KEY_FILE = Path("pq_server_keys.json")
PUB_KEY_FILE = Path("pq_server_pub.json")


def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))


# ========= 1. 鍵生成まわり（サーバーで使用） =========

def ensure_server_keys() -> None:
    """
    サーバー用PQ鍵が無ければ生成して保存する。
    すでにファイルがある場合は何もしない。
    """
    if SERVER_KEY_FILE.exists() and PUB_KEY_FILE.exists():
        return

    # --- Dilithium2 鍵ペア生成（格子ベースPQC）---
    if HAVE_DILITHIUM:
        dil_pk, dil_sk = dilithium2.generate_keypair()  # type: ignore
    else:
        dil_pk, dil_sk = b"", b""

    # --- SPHINCS+ 鍵ペア生成（ハッシュベースPQC）---
    seed = os.urandom(sphincs.crypto_sign_SEEDBYTES)
    spx_pk, spx_sk = sphincs.generate_keypair(seed)

    server_data = {
        "dil_pk": _b64e(dil_pk),
        "dil_sk": _b64e(dil_sk),
        "spx_pk": _b64e(spx_pk),
        "spx_sk": _b64e(spx_sk),
    }
    SERVER_KEY_FILE.write_text(json.dumps(server_data, indent=2), encoding="utf-8")

    pub_data = {
        "dil_pk": server_data["dil_pk"],
        "spx_pk": server_data["spx_pk"],
    }
    PUB_KEY_FILE.write_text(json.dumps(pub_data, indent=2), encoding="utf-8")

    print("✅ PQサーバー鍵を生成しました。")
    print("   - サーバー秘密鍵 :", SERVER_KEY_FILE)
    print("   - 公開鍵ファイル :", PUB_KEY_FILE)


def load_server_keys() -> tuple[bytes, bytes, bytes, bytes]:
    """サーバー用 Dilithium / SPHINCS+ 鍵を読み込む。"""
    data = json.loads(SERVER_KEY_FILE.read_text(encoding="utf-8"))
    dil_pk = _b64d(data["dil_pk"])
    dil_sk = _b64d(data["dil_sk"])
    spx_pk = _b64d(data["spx_pk"])
    spx_sk = _b64d(data["spx_sk"])
    return dil_pk, dil_sk, spx_pk, spx_sk


def load_public_keys() -> tuple[bytes, bytes]:
    """
    クライアント側でサーバーの公開鍵を読み込む。
    （まだ無ければ「先にサーバーを一度起動して」とエラー）
    """
    if not PUB_KEY_FILE.exists():
        raise FileNotFoundError(
            "PQ公開鍵ファイルがありません。先にサーバー側(stage96_server.py)を一度起動してください。"
        )
    data = json.loads(PUB_KEY_FILE.read_text(encoding="utf-8"))
    dil_pk = _b64d(data["dil_pk"])
    spx_pk = _b64d(data["spx_pk"])
    return dil_pk, spx_pk


# ========= 2. ハイブリッド署名 / 検証 =========

def hybrid_sign(message: bytes, dil_sk: bytes, spx_sk: bytes) -> bytes:
    """
    ハイブリッド署名（Dilithium2 + SPHINCS+）を作る。

    先頭2バイト: Dilithium署名の長さ (len_dil, big-endian)
    その後: [Dilithium署名(len_dilバイト)] + [SPHINCS署名]

    Dilithium が使えない環境では len_dil = 0 にし、
    実際には SPHINCS+ だけで署名を行う。
    """
    # SPHINCS+ 署名は必須
    sig_spx = sphincs.sign(message, spx_sk)

    if HAVE_DILITHIUM and dil_sk:
        sig_dil = dilithium2.sign(message, dil_sk)  # type: ignore
        len_dil = len(sig_dil).to_bytes(2, "big")
        return len_dil + sig_dil + sig_spx
    else:
        # Dilithium なしモード
        len_dil = (0).to_bytes(2, "big")
        return len_dil + sig_spx


def hybrid_verify(message: bytes,
                  hybrid_sig: bytes,
                  dil_pk: bytes,
                  spx_pk: bytes) -> bool:
    """
    ハイブリッド署名を検証する。

    Dilithium が使える & len_dil > 0 の時:
      Dilithium署名 + SPHINCS署名の両方を検証。
    それ以外（Dilithiumなしモード）の時:
      SPHINCS署名だけを検証する。
    """
    if len(hybrid_sig) < 2:
        return False

    len_dil = int.from_bytes(hybrid_sig[:2], "big")

    if len_dil > 0 and HAVE_DILITHIUM:
        # Dilithium 部分と SPHINCS 部分に分割
        if len(hybrid_sig) < 2 + len_dil:
            return False

        sig_dil = hybrid_sig[2: 2 + len_dil]
        sig_spx = hybrid_sig[2 + len_dil:]

        try:
            ok_dil = dilithium2.verify(message, sig_dil, dil_pk)  # type: ignore
        except Exception:
            ok_dil = False
    else:
        # Dilithium なしモード（または長さ0）の場合は SPHINCS のみ
        sig_spx = hybrid_sig[2:]
        ok_dil = True  # Dilithium はチェックしない

    try:
        ok_spx = sphincs.verify(message, sig_spx, spx_pk)
    except Exception:
        ok_spx = False

    return bool(ok_dil and ok_spx)

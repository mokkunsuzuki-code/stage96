# stage96_client.py
#
# Stage96 クライアント
# - final_key.bin を読み込み
# - サーバーPQ公開鍵を読み込み
# - ハンドシェイク:
#   * client_nonce を送信
#   * server_nonce + PQ署名 を受信し検証
# - 検証OKなら AES-GCM でメッセージを暗号化して送信

import hashlib
import socket

from crypto_utils import load_final_key, derive_aes_key, aes_encrypt
from pq_sign import load_public_keys, hybrid_verify
from protocol import send_with_header, recv_with_header


HOST = "127.0.0.1"
PORT = 9600


def main() -> None:
    # 1. QKD鍵とサーバーのPQ公開鍵を読み込み
    final_key = load_final_key()
    dil_pk, spx_pk = load_public_keys()

    print("✅ Stage96 クライアント起動準備完了")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        print(f"⏳ サーバー {HOST}:{PORT} に接続します...")
        sock.connect((HOST, PORT))
        print("✅ サーバーに接続しました。")

        # --- ハンドシェイク ---

        import os

        client_nonce = os.urandom(16)
        print(f"🧩 生成: client_nonce = {client_nonce.hex()}")

        # 1) client_nonce を送信
        send_with_header(sock, client_nonce)
        print("📤 client_nonce を送信しました。")

        # 2) サーバーノンスと署名を受信
        server_nonce = recv_with_header(sock)
        hybrid_sig = recv_with_header(sock)

        if server_nonce is None or hybrid_sig is None:
            print("❌ サーバーからのハンドシェイク応答を受信できませんでした。")
            return

        print(f"📥 受信: server_nonce = {server_nonce.hex()}")
        print(f"📥 受信: PQ署名サイズ = {len(hybrid_sig)} バイト")

        # 3) トランスクリプトを再計算して署名を検証
        key_hash = hashlib.sha256(final_key).digest()
        transcript = b"STAGE96|" + key_hash + client_nonce + server_nonce

        if not hybrid_verify(transcript, hybrid_sig, dil_pk, spx_pk):
            print("❌ PQ署名の検証に失敗しました。MITM攻撃の可能性があります。")
            return

        print("✅ PQ署名の検証に成功しました。サーバーの正当性を確認。")

        # 4) 共通AES鍵を導出
        aes_key = derive_aes_key(final_key, client_nonce, server_nonce)
        print("🔑 AESセッション鍵を導出しました。")

        # --- メッセージ入力 & 送信 ---

        msg = input("\n送信するメッセージを入力してください: ")
        plaintext = msg.encode("utf-8")

        nonce, ciphertext = aes_encrypt(aes_key, plaintext)
        packet = nonce + ciphertext

        send_with_header(sock, packet)
        print("📤 暗号メッセージを送信しました。")

    print("\n🟢 Stage96 クライアント処理を終了します。")


if __name__ == "__main__":
    main()

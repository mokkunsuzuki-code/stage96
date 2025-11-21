# stage96_server.py
#
# Stage96 サーバー（検証側）
# - QKD鍵(final_key.bin)を読み込み
# - PQ署名鍵を生成・読み込み
# - クライアントとハンドシェイク
#   * client_nonce を受信
#   * server_nonce を生成
#   * (QKD鍵ハッシュ + 2つのノンス) に Dilithium+SPHINCS+ で署名
# - AES-GCM セッション鍵を共有して、暗号メッセージを受信・復号

import hashlib
import socket

from crypto_utils import load_final_key, derive_aes_key, aes_decrypt
from pq_sign import ensure_server_keys, load_server_keys, hybrid_sign
from protocol import send_with_header, recv_with_header


HOST = "127.0.0.1"
PORT = 9600


def main() -> None:
    # 1. QKD鍵とPQ署名鍵の準備
    final_key = load_final_key()
    ensure_server_keys()
    dil_pk, dil_sk, spx_pk, spx_sk = load_server_keys()

    print("✅ Stage96 サーバー起動準備完了")
    print(f"   待受: {HOST}:{PORT}")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.bind((HOST, PORT))
        server.listen(1)
        print("⏳ クライアントからの接続を待っています...")

        conn, addr = server.accept()
        with conn:
            print(f"✅ クライアント接続: {addr}")

            # --- ハンドシェイク ---

            # 1) クライアントノンスを受信
            client_nonce = recv_with_header(conn)
            if client_nonce is None:
                print("❌ クライアントからノンスを受信できませんでした。")
                return
            print(f"📥 受信: client_nonce = {client_nonce.hex()}")

            # 2) サーバーノンスを生成
            import os

            server_nonce = os.urandom(16)
            print(f"🧩 生成: server_nonce = {server_nonce.hex()}")

            # 3) ハンドシェイクのトランスクリプトを作成
            key_hash = hashlib.sha256(final_key).digest()
            transcript = b"STAGE96|" + key_hash + client_nonce + server_nonce

            # 4) Dilithium2 + SPHINCS+ のハイブリッド署名
            hybrid_sig = hybrid_sign(transcript, dil_sk, spx_sk)
            print(f"✍ PQ署名サイズ: {len(hybrid_sig)} バイト")

            # 5) サーバーノンスと署名を送信
            send_with_header(conn, server_nonce)
            send_with_header(conn, hybrid_sig)
            print("📤 ハンドシェイク応答(ノンス+署名)を送信しました。")

            # 6) 共通AES鍵を導出
            aes_key = derive_aes_key(final_key, client_nonce, server_nonce)
            print("🔑 AESセッション鍵を導出しました。")

            # --- 暗号メッセージ受信 ---

            packet = recv_with_header(conn)
            if packet is None:
                print("❌ 暗号メッセージを受信できませんでした。")
                return

            if len(packet) < 12:
                print("❌ 受信パケットが短すぎます。")
                return

            nonce = packet[:12]
            ciphertext = packet[12:]
            print(f"📥 受信: 暗号データ {len(ciphertext)} バイト")

            try:
                plaintext = aes_decrypt(aes_key, nonce, ciphertext)
            except Exception as e:
                print("❌ 復号に失敗しました。改ざんの可能性があります。")
                print("   エラー:", repr(e))
                return

            try:
                message = plaintext.decode("utf-8")
            except UnicodeDecodeError:
                message = repr(plaintext)

            print("✅ 受信メッセージ（復号済み）:")
            print("   ", message)

    print("\n🟢 Stage96 サーバー処理を終了します。")


if __name__ == "__main__":
    main()

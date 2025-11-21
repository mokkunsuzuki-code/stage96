# protocol.py
#
# 長さヘッダ付きの送受信ユーティリティ（TCP用）

import socket


def send_with_header(sock: socket.socket, data: bytes) -> None:
    """先頭4バイトに長さを付けて送信。"""
    length = len(data)
    header = length.to_bytes(4, "big")
    sock.sendall(header + data)


def _recv_exact(sock: socket.socket, size: int) -> bytes | None:
    """指定バイト数きっちり受信。切断されたら None。"""
    buf = b""
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


def recv_with_header(sock: socket.socket) -> bytes | None:
    """先頭4バイトの長さを読んで、その分のデータを受信。"""
    header = _recv_exact(sock, 4)
    if header is None:
        return None
    length = int.from_bytes(header, "big")
    if length == 0:
        return b""
    return _recv_exact(sock, length)

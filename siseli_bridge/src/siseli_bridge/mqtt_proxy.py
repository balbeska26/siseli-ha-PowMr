import asyncio
import json
import random
import socket
import string
import struct
import subprocess
import threading
from typing import Callable, Optional, Set

from .loggers import log

INJECT_INTERVAL_SEC = 170
POLL_PERIOD_MS = 3000
POLL_DURATION_MS = 180000
BLOCKS_TO_POLL = ["PS4Z", "Sgx0", "zsui"]
SO_ORIGINAL_DST = 80

def _get_original_dst(writer: asyncio.StreamWriter, fallback_host: str, fallback_port: int) -> tuple[str, int]:
    try:
        sock = writer.get_extra_info("socket")
        raw = sock.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
        port, ip_bytes = struct.unpack("!2xH4s8x", raw)
        return socket.inet_ntoa(ip_bytes), port
    except Exception:
        return fallback_host, fallback_port

def _encode_remaining_length(length: int) -> bytes:
    encoded = bytearray()
    while True:
        digit = length % 128
        length //= 128
        if length > 0:
            digit |= 0x80
        encoded.append(digit)
        if length == 0:
            break
    return bytes(encoded)

async def _read_mqtt_packet(reader: asyncio.StreamReader) -> Optional[bytes]:
    try:
        first_byte = await reader.readexactly(1)
    except (asyncio.IncompleteReadError, ConnectionError, OSError):
        return None

    multiplier = 1
    remaining_length = 0
    raw_len_bytes = bytearray()

    while True:
        try:
            byte_data = await reader.readexactly(1)
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            return None
        b = byte_data[0]
        raw_len_bytes.append(b)
        remaining_length += (b & 127) * multiplier
        if (b & 128) == 0:
            break
        multiplier *= 128
        if multiplier > 128 * 128 * 128:
            raise ValueError("Invalid MQTT remaining length")

    try:
        payload = await reader.readexactly(remaining_length) if remaining_length > 0 else b""
    except (asyncio.IncompleteReadError, ConnectionError, OSError):
        return None

    return first_byte + bytes(raw_len_bytes) + payload

def _parse_publish(packet: bytes) -> Optional[tuple[str, bytes]]:
    if ((packet[0] >> 4) & 0x0F) != 3:
        return None
    qos = (packet[0] >> 1) & 0x03

    idx = 1
    while idx < len(packet) and (packet[idx] & 0x80):
        idx += 1
    idx += 1

    if idx + 2 > len(packet):
        return None

    topic_len = int.from_bytes(packet[idx : idx + 2], "big")
    idx += 2
    if idx + topic_len > len(packet):
        return None
    topic = packet[idx : idx + topic_len].decode("utf-8", errors="ignore")
    idx += topic_len

    if qos > 0:
        idx += 2

    return topic, packet[idx:]

def _parse_subscribe_topics(packet: bytes) -> list[str]:
    if ((packet[0] >> 4) & 0x0F) != 8:
        return []
    idx = 1
    while idx < len(packet) and (packet[idx] & 0x80):
        idx += 1
    idx += 3

    topics = []
    while idx + 2 <= len(packet):
        t_len = int.from_bytes(packet[idx : idx + 2], "big")
        idx += 2
        if idx + t_len + 1 > len(packet):
            break
        topics.append(packet[idx : idx + t_len].decode("utf-8", errors="ignore"))
        idx += t_len + 1
    return topics

def _build_publish(topic: str, payload: bytes) -> bytes:
    topic_bytes = topic.encode("utf-8")
    var_header = len(topic_bytes).to_bytes(2, "big") + topic_bytes
    remaining = var_header + payload
    return bytes([0x30]) + _encode_remaining_length(len(remaining)) + remaining

def _gen_token(length: int = 8) -> str:
    return "".join(random.choices(string.ascii_letters + string.digits, k=length))

class _ProxySession:
    def __init__(
        self,
        dtu_reader: asyncio.StreamReader,
        dtu_writer: asyncio.StreamWriter,
        cloud_host: str,
        cloud_port: int,
        on_dtu_publish: Callable[[str, bytes], None],
        on_cloud_publish: Optional[Callable[[str, bytes], None]] = None,
    ):
        self.dtu_reader = dtu_reader
        self.dtu_writer = dtu_writer
        self.cloud_host = cloud_host
        self.cloud_port = cloud_port
        self.on_dtu_publish = on_dtu_publish
        self.on_cloud_publish = on_cloud_publish

        self.cloud_reader: Optional[asyncio.StreamReader] = None
        self.cloud_writer: Optional[asyncio.StreamWriter] = None
        self.dtu_id: Optional[str] = None
        self.rpc_topic: Optional[str] = None
        self.injected_tokens: Set[str] = set()
        self.dtu_lock = asyncio.Lock()
        self.running = True

    async def _send_to_dtu(self, data: bytes) -> None:
        async with self.dtu_lock:
            if not self.dtu_writer.is_closing():
                self.dtu_writer.write(data)
                await self.dtu_writer.drain()

    async def _send_to_cloud(self, data: bytes) -> None:
        if self.cloud_writer and not self.cloud_writer.is_closing():
            self.cloud_writer.write(data)
            await self.cloud_writer.drain()

    def _learn_topic(self, topic: str) -> None:
        if not self.dtu_id:
            parts = topic.split("/")
            if len(parts) >= 2 and parts[0] == "dtu":
                self.dtu_id = parts[1]
                if not self.rpc_topic:
                    self.rpc_topic = f"dtu/{self.dtu_id}/sub/service/dev_rpc"
                log(f"[MQTT PROXY] Detected DTU={self.dtu_id}, RPC topic={self.rpc_topic}", level="info")
    async def _dtu_to_cloud(self) -> None:
        while self.running:
            pkt = await _read_mqtt_packet(self.dtu_reader)
            if pkt is None:
                break

            sub_topics = _parse_subscribe_topics(pkt)
            if sub_topics:
                log(f"[MQTT PROXY] DTU subscribed to: {sub_topics}", level="info")
                for st in sub_topics:
                    if "rpc" in st and not st.endswith("_reply"):
                        self.rpc_topic = st
                        log(f"[MQTT PROXY] Learned exact RPC topic from SUBSCRIBE: {self.rpc_topic}", level="info")

            parsed = _parse_publish(pkt)
            if parsed:
                topic, payload = parsed
                self._learn_topic(topic)

                if topic.endswith("/dev_rpc_reply"):
                    try:
                        start = payload.find(b"{")
                        data = json.loads(payload[start:].decode("utf-8")) if start >= 0 else {}
                        token = data.get("t")
                        if token in self.injected_tokens:
                            self.injected_tokens.remove(token)
                            log(
                                f"[MQTT PROXY] Intercepted local RPC ACK t={token}, e={data.get('e')}",
                                level="info",
                            )
                            continue
                    except Exception:
                        pass

                try:
                    self.on_dtu_publish(topic, payload)
                except Exception as exc:
                    log(f"[MQTT PROXY] Decode callback error: {exc}", level="error")

            await self._send_to_cloud(pkt)

    async def _cloud_to_dtu(self) -> None:
        while self.running:
            pkt = await _read_mqtt_packet(self.cloud_reader)
            if pkt is None:
                break

            parsed = _parse_publish(pkt)
            if parsed:
                topic, payload = parsed
                if "dev_rpc" in topic and not topic.endswith("_reply"):
                    self.rpc_topic = topic
                if self.on_cloud_publish:
                    try:
                        self.on_cloud_publish(topic, payload)
                    except Exception as exc:
                        log(f"[MQTT PROXY] Cloud callback error: {exc}", level="error")

            await self._send_to_dtu(pkt)

    async def _injector(self) -> None:
        await asyncio.sleep(10)
        while self.running:
            if not self.rpc_topic:
                await asyncio.sleep(2)
                continue

            if len(self.injected_tokens) > 10:
                self.injected_tokens.clear()

            token = _gen_token(8)
            sender_id = _gen_token(9)
            self.injected_tokens.add(token)

            cmd = {
                "c": 5,
                "t": token,
                "s": sender_id,
                "i": 513,
                "b": {
                    "cns": BLOCKS_TO_POLL,
                    "rp": POLL_PERIOD_MS,
                    "rt": POLL_DURATION_MS,
                    "sc": 1,
                },
            }
            payload = b"\x00" + json.dumps(cmd, separators=(",", ":")).encode("utf-8")
            pkt = _build_publish(self.rpc_topic, payload)

            log(f"[MQTT PROXY] Injecting poll RPC to {self.rpc_topic} (t={token})", level="info")
            await self._send_to_dtu(pkt)
            await asyncio.sleep(INJECT_INTERVAL_SEC)

    async def run(self) -> None:
        peer = self.dtu_writer.get_extra_info("peername")
        dst_host, dst_port = _get_original_dst(self.dtu_writer, self.cloud_host, self.cloud_port)
        log(f"[MQTT PROXY] Inverter connected from {peer} -> cloud {dst_host}:{dst_port}", level="info")
        try:
            self.cloud_reader, self.cloud_writer = await asyncio.open_connection(dst_host, dst_port)
            tasks = [
                asyncio.create_task(self._dtu_to_cloud()),
                asyncio.create_task(self._cloud_to_dtu()),
                asyncio.create_task(self._injector()),
            ]
            _, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for t in pending:
                t.cancel()
        except Exception as exc:
            log(f"[MQTT PROXY] Session ended: {exc}", level="warning")
        finally:
            self.running = False
            self.dtu_writer.close()
            if self.cloud_writer:
                self.cloud_writer.close()

async def _tcp_relay_session(
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
    remote_host: str,
    remote_port: int,
) -> None:
    try:
        remote_reader, remote_writer = await asyncio.open_connection(remote_host, remote_port)
    except Exception as exc:
        log(f"[HTTP RELAY] Connect to {remote_host}:{remote_port} failed: {exc}", level="warning")
        client_writer.close()
        return

    async def pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
        try:
            while True:
                data = await src.read(4096)
                if not data:
                    break
                dst.write(data)
                await dst.drain()
        except Exception:
            pass
        finally:
            if not dst.is_closing():
                dst.close()

    await asyncio.gather(
        pipe(client_reader, remote_writer),
        pipe(remote_reader, client_writer),
    )

def enable_iptables_redirect(inverter_ip: str, target_host: str, target_port: int, proxy_port: int) -> None:
    subprocess.run(["sysctl", "-w", "net.ipv4.ip_forward=1"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(
        ["sh", "-c", "for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 > \"$f\"; done"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    subprocess.run(["nft", "delete", "table", "ip", "siseli_mitm"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    ruleset = (
        f"table ip siseli_mitm {{\n"
        f"  chain prerouting {{\n"
        f"    type nat hook prerouting priority -150; policy accept;\n"
        f"    ip saddr {inverter_ip} tcp dport {target_port} redirect to :{proxy_port}\n"
        f"    ip saddr {inverter_ip} ip daddr 8.212.16.60 tcp dport 80 redirect to :{proxy_port + 1}\n"
        f"  }}\n"
        f"  chain postrouting {{\n"
        f"    type nat hook postrouting priority srcnat; policy accept;\n"
        f"    ip saddr {inverter_ip} udp dport 53 masquerade\n"
        f"  }}\n"
        f"}}\n"
    )
    res = subprocess.run(["nft", "-f", "-"], input=ruleset.encode("utf-8"), capture_output=True)
    if res.returncode == 0:
        log(
            f"[MQTT PROXY] nftables REDIRECT enabled: ANY:{target_port} -> :{proxy_port}, HTTP -> :{proxy_port + 1}",
            level="info",
        )
    else:
        log(f"[MQTT PROXY] nftables ERROR: {res.stderr.decode('utf-8', errors='ignore')}", level="error")

def disable_iptables_redirect(inverter_ip: str, target_host: str, target_port: int, proxy_port: int) -> None:
    try:
        subprocess.run(["nft", "delete", "table", "ip", "siseli_mitm"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        log("[MQTT PROXY] nftables REDIRECT removed", level="info")
    except Exception as exc:
        log(f"[MQTT PROXY] Could not remove nftables table: {exc}", level="warning")

def start_mqtt_proxy(
    cloud_host: str,
    cloud_port: int,
    listen_port: int,
    on_dtu_publish: Callable[[str, bytes], None],
    on_cloud_publish: Optional[Callable[[str, bytes], None]] = None,
) -> threading.Thread:
    def _runner() -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)

        async def _serve() -> None:
            mqtt_server = await asyncio.start_server(
                lambda r, w: _ProxySession(
                    r, w, cloud_host, cloud_port, on_dtu_publish, on_cloud_publish
                ).run(),
                "0.0.0.0",
                listen_port,
            )
            http_server = await asyncio.start_server(
                lambda r, w: _tcp_relay_session(r, w, "8.212.16.60", 80),
                "0.0.0.0",
                listen_port + 1,
            )
            log(f"[MQTT PROXY] Listening on :{listen_port} (MQTT) and :{listen_port + 1} (HTTP)", level="info")
            async with mqtt_server, http_server:
                await asyncio.gather(
                    mqtt_server.serve_forever(),
                    http_server.serve_forever(),
                )

        loop.run_until_complete(_serve())

    thread = threading.Thread(target=_runner, name="mqtt-mitm-proxy", daemon=True)
    thread.start()
    return thread


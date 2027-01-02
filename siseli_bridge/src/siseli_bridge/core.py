# Local telemetry extensions for PowMr/Siseli bridges.
import base64
import json
import logging
import os
import signal
import socket
import threading
import time
import warnings
from typing import Optional

from scapy.all import (  # type: ignore
    ARP,
    IP,
    TCP,
    UDP,
    AsyncSniffer,
    Ether,
    Raw,
    conf,
    get_if_hwaddr,
    getmacbyip,
    sendp,
)

from .config import *
from .loggers import log, log_kv, log_payload_preview
from .sensors import SENSORS
from . import state as _state
from .mqtt import (
    CHARGER_SOURCE_OPTIONS,
    OUTPUT_SOURCE_OPTIONS,
    client,
    publish_availability,
    publish_grouped_state,
    publish_sensor_discovery,
    register_control_handler,
    set_local_telemetry_available,
    set_temperature_telemetry_available,
    start_mqtt,
)
from .parsers import (
    SEEN_MQTT_TOPICS,
    SolarParser,
    append_stream_data,
    drop_flow,
    extract_publish_payload,
    mqtt_type_name,
    reset_flow,
)
from .tcp_injector import MqttTcpInjector
from .version import __version__ as VERSION

warnings.filterwarnings("ignore", category=DeprecationWarning)
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

tcp_injector = MqttTcpInjector()
INJECT_INTERVAL_SEC = 170


def norm_mac(mac: Optional[str]) -> Optional[str]:
    if not mac:
        return None
    return mac.strip().lower().replace("-", ":")


def send_layer2(frame, iface: Optional[str] = None) -> None:
    if iface:
        sendp(frame, verbose=False, iface=iface)
    else:
        sendp(frame, verbose=False)


INV_MAC: Optional[str] = None
RTR_MAC: Optional[str] = None
sniffer: Optional[AsyncSniffer] = None

from .config import STATE_CACHE_FILE

ENERGY_COUNTER_KEYS = (
    "c_battery_charge_energy_kwh",
    "c_battery_discharge_energy_kwh",
    "c_grid_import_energy_kwh",
)

GRID_IMPORT_DEADBAND_STEPS = 4.0


def load_cached_state(path: str = STATE_CACHE_FILE) -> None:
    try:
        if os.path.exists(path):
            with open(path, "r") as f:
                cached = json.load(f)
            if not isinstance(cached, dict):
                log(f"[CACHE] Ignoring {path}: expected an object, got {type(cached).__name__}", level="error")
                return

            dropped = []
            for key in ENERGY_COUNTER_KEYS:
                value = cached.get(key)
                if value is None:
                    continue
                if not isinstance(value, (int, float)) or value < 0 or value != value or value in (float("inf"), float("-inf")):
                    dropped.append(key)
                    cached.pop(key, None)
            if dropped:
                log(f"[CACHE] Dropped invalid energy counters: {', '.join(dropped)}", level="warning")

            if RESET_ENERGY_COUNTERS:
                for key in ENERGY_COUNTER_KEYS:
                    cached.pop(key, None)
                log(
                    "[CACHE] RESET_ENERGY_COUNTERS is on: calculated energy totals zeroed. "
                    "Turn the option back off so they are not zeroed again on the next restart.",
                    level="warning",
                )

            _state.LAST_STATE.update(cached)
    except Exception as e:
        log(f"[CACHE] Error loading state: {e}", level="error")


OWN_MAC: Optional[str] = None
DROPPED_NON_TARGET = {}


def resolve_own_mac() -> Optional[str]:
    global OWN_MAC
    if OWN_MAC is not None:
        return OWN_MAC
    try:
        OWN_MAC = norm_mac(get_if_hwaddr(SNIFF_IFACE or conf.iface))
    except Exception:
        OWN_MAC = None
    return OWN_MAC


KNOWN_INVERTER_MACS = set()
KNOWN_ROUTER_MACS = set()
LAST_PACKET_TS = 0.0
MODBUS_REGISTER_CACHE_FILE = "/data/modbus_registers.json"
PENDING_MODBUS: dict[str, dict] = {}
MODBUS_REGISTERS: dict[str, dict] = {}
def publish_powmr_live_block(address: int, values: list[int]) -> None:
    """Publish the two passive live-data blocks used by PowMr Wi-Fi dongles."""
    state_update: dict[str, object] = {}

    individual_live_registers = {
        4502: ("grid_v", 0.1),
        4503: ("grid_hz", 0.1),
        4504: ("pv_v", 0.1),
        4505: ("pv_w", 1.0),
        4506: ("bat_v", 0.1),
        4507: ("bat_cap", 1.0),
        4508: ("bat_charge_current", 1.0),
        4509: ("dischg_current", 1.0),
        4510: ("out_v", 0.1),
        4511: ("out_hz", 0.1),
        4512: ("apparent_va", 1.0),
        4513: ("load_w", 1.0),
        4514: ("load_pct", 1.0),
        4530: ("status_code", 1.0),
        4557: ("inverter_temperature_c", 1.0),
    }
    if len(values) == 1 and address in individual_live_registers:
        key, multiplier = individual_live_registers[address]
        value = values[0] * multiplier
        state_update = {key: int(value) if multiplier == 1.0 else value}
        if key == "grid_v":
            state_update["grid_active"] = values[0] >= 500
        elif key == "out_v":
            state_update["load_enabled"] = values[0] >= 900

    elif address == 4501 and len(values) == 45:
        settings_flags = values[34]
        pv_voltage = values[3] / 10.0
        pv_power = values[4]
        bat_voltage = values[5] / 10.0
        battery_charge_power = bat_voltage * values[7] if values[7] > 0 else 0.0
        battery_discharge_power = bat_voltage * values[8] if values[8] > 0 else 0.0
        grid_freq = values[2] / 10.0
        out_freq = values[10] / 10.0
        plausible = (grid_freq == 0.0 or 40.0 <= grid_freq <= 70.0) and (
            out_freq == 0.0 or 40.0 <= out_freq <= 70.0
        )
        load_power = values[12]
        grid_import_power = max(
            load_power + battery_charge_power - pv_power - battery_discharge_power,
            0.0,
        )
        grid_v = values[1] / 10.0
        out_v = values[9] / 10.0
        if (
            plausible
            and out_v > grid_v + 2.0
            and grid_import_power < GRID_IMPORT_DEADBAND_STEPS * bat_voltage
        ):
            grid_import_power = 0.0
        grid_import_key = (
            {"c_grid_import_power_w": int(round(grid_import_power))}
            if plausible
            else {}
        )
        state_update = {
            "grid_v": grid_v,
            "grid_hz": values[2] / 10.0,
            "pv_v": pv_voltage,
            "pv_w": pv_power,
            "pv_current_a": round(pv_power / pv_voltage, 2) if pv_voltage > 0 else 0.0,
            "pv_surplus_w": max(pv_power - load_power, 0),
            "pv_generating": bool(pv_power > 0),
            "bat_v": bat_voltage,
            "bat_cap": values[6],
            "bat_charge_current": values[7],
            "dischg_current": values[8],
            "c_battery_charge_power_w": int(round(battery_charge_power)),
            "c_battery_discharge_power_w": int(round(battery_discharge_power)),
            "out_v": out_v,
            "out_hz": values[10] / 10.0,
            "apparent_va": values[11],
            "load_w": load_power,
            "load_pct": values[13],
            **grid_import_key,
            "overload_flag_raw": values[15],
            "overload_active": bool(values[15] & 0x0001),
            "status_code": values[29],
            **(
                {"load_enabled": values[9] >= 900, "grid_active": values[1] >= 500}
                if plausible
                else {}
            ),
            "settings_flags_4535_raw": settings_flags,
            "overload_restart_function": "On" if settings_flags & 0x0008 else "Off",
            "over_temperature_restart_function": "On" if settings_flags & 0x0010 else "Off",
            "buzzer_function": "On" if settings_flags & 0x0001 else "Off",
            "automatic_return_to_first_page": "On" if settings_flags & 0x0040 else "Off",
            "lcd_back_lighting": "On" if settings_flags & 0x0004 else "Off",
            "beep_on_primary_source_fail": "On" if settings_flags & 0x0020 else "Off",
            "overload_to_bypass_function": "On" if settings_flags & 0x0080 else "Off",
            "record_fault_code": "On" if settings_flags & 0x0100 else "Off",
            "battery_equalization_mode": "Enable" if settings_flags & 0x0200 else "Disable",
            "battery_equalization_immediate": "On" if settings_flags & 0x0400 else "Off",
            "charging_priority_order": {
                0: "Solar first (CSO)",
                1: "Solar and Utility (SNU)",
                2: "Only Solar (OSO)",
            }.get(values[35], f"Code {values[35]} (variant)"),
            "working_mode": {
                0: "USB",
                1: "SUB",
                2: "SBU",
                3: "MKS",
            }.get(values[36], f"Code {values[36]} (variant)"),
            "mains_input_range": {
                0: "Appliances (90-280 VAC)", 1: "UPS (170-280 VAC)",
            }.get(values[37], f"Code {values[37]} (variant)"),
            "battery_type": {
                0: "AGM/Sealed", 1: "Flooded", 2: "User-defined",
            }.get(values[38], f"Code {values[38]} (variant)"),
            "output_set_frequency": {0: 50, 1: 60}.get(values[39], values[39]),
            "maximum_total_charging_current_a": values[40],
            "output_set_voltage": values[41],
            "max_utility_charge_current_a": values[42],
            "return_to_mains_mode_voltage_v": values[43] / 10.0,
            "return_to_battery_mode_voltage_v": values[44] / 10.0,
        }
        if values[11] > 0:
            state_update["load_power_factor"] = round(100.0 * values[12] / values[11], 1)
        if values[9] > 0:
            state_update["load_current_a"] = round(values[11] / (values[9] / 10.0), 2)
    elif address == 4546 and len(values) == 16:
        flags_4553 = values[7]
        flags_4554 = values[8]
        state_update = {
            "on_battery": bool(flags_4554 & 0x0001),
            "charger_status": {0: "Off", 1: "Idle", 2: "Active"}.get(values[9], f"Code {values[9]} (variant)"),
            "charger_status_raw": values[9],
            "status_flags_4553_raw": flags_4553,
            "status_flags_4554_raw": flags_4554,
            "inverter_temperature_c": values[11],
            "strong_charging_voltage_v": values[0] / 10.0,
            "float_charging_voltage_v": values[1] / 10.0,
            "low_electric_lock_voltage_v": values[2] / 10.0,
            "battery_equalization_voltage_v": values[3] / 10.0,
            "equalization_time": f"{values[4]} min",
            "equalization_overtime": f"{values[5]} min",
            "equalization_interval": f"{values[6]} days",
        }

    if not state_update:
        return

    _state.update_state(state_update)
    try:
        _state.atomic_write_json(STATE_CACHE_FILE, _state.snapshot_state())
    except OSError as exc:
        log(f"[STATE CACHE ERROR] {exc}", level="error")

    for key in state_update:
        if key in SENSORS and key not in _state.PUBLISHED_SENSOR_KEYS:
            publish_sensor_discovery(key)
    publish_grouped_state(state_update)
    log_kv("[MODBUS LIVE TELEMETRY]", address=address, values=state_update)
def _siseli_json(payload: bytes) -> Optional[dict]:
    start = payload.find(b"{")
    end = payload.rfind(b"}")
    if start < 0 or end < start:
        return None
    try:
        value = json.loads(payload[start:end + 1].decode("utf-8"))
        return value if isinstance(value, dict) else None
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None


def _modbus_crc(data: bytes) -> int:
    crc = 0xFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if crc & 1 else crc >> 1
    return crc


def _valid_modbus_frame(frame: bytes) -> bool:
    return len(frame) >= 4 and _modbus_crc(frame[:-2]) == int.from_bytes(frame[-2:], "little")


def _decode_live_register(data: bytes) -> int:
    if len(data) != 2:
        raise ValueError("a register must contain exactly two bytes")
    return int.from_bytes(data, "little")


def _persist_modbus_registers() -> None:
    try:
        with open(MODBUS_REGISTER_CACHE_FILE, "w") as file:
            json.dump(MODBUS_REGISTERS, file, sort_keys=True)
    except OSError as exc:
        log(f"[MODBUS CACHE ERROR] {exc}", level="error")


def record_modbus_request(payload: bytes) -> None:
    message = _siseli_json(payload)
    if not message:
        return
    encoded = message.get("b", {}).get("ci") if isinstance(message.get("b"), dict) else None
    transaction = message.get("t")
    if not isinstance(encoded, str) or not isinstance(transaction, str):
        return
    try:
        frame = base64.b64decode(encoded, validate=True)
    except Exception:
        return
    if len(frame) != 8 or not _valid_modbus_frame(frame) or frame[1] not in {3, 4}:
        return

    if len(PENDING_MODBUS) >= 128:
        oldest = min(PENDING_MODBUS, key=lambda key: PENDING_MODBUS[key]["seen"])
        PENDING_MODBUS.pop(oldest, None)
    request = {
        "unit": frame[0],
        "function": frame[1],
        "address": int.from_bytes(frame[2:4], "big"),
        "count": int.from_bytes(frame[4:6], "big"),
        "seen": time.time(),
    }
    PENDING_MODBUS[transaction] = request
    log_kv("[MODBUS REQUEST]", transaction=transaction, **request)


def record_modbus_response(payload: bytes) -> None:
    message = _siseli_json(payload)
    if not message:
        return
    encoded = message.get("b", {}).get("co") if isinstance(message.get("b"), dict) else None
    transaction = message.get("t")
    if not isinstance(encoded, str) or not isinstance(transaction, str):
        return
    request = PENDING_MODBUS.pop(transaction, None)
    if request is None:
        return
    try:
        frame = base64.b64decode(encoded, validate=True)
    except Exception:
        log_kv("[MODBUS RESPONSE INVALID]", transaction=transaction, reason="invalid_base64")
        return
    if not _valid_modbus_frame(frame):
        log_kv("[MODBUS RESPONSE INVALID]", transaction=transaction, reason="bad_crc", frame=frame.hex())
        return
    if len(frame) < 5 or frame[0] != request["unit"] or frame[1] != request["function"]:
        log_kv("[MODBUS RESPONSE INVALID]", transaction=transaction, reason="request_response_mismatch", frame=frame.hex())
        return

    byte_count = frame[2]
    data = frame[3:-2]
    if byte_count != len(data) or byte_count != request["count"] * 2:
        log_kv("[MODBUS RESPONSE INVALID]", transaction=transaction, reason="unexpected_length", frame=frame.hex())
        return

    now = time.time()
    register_values: list[int] = []
    for offset in range(request["count"]):
        address = request["address"] + offset
        value = _decode_live_register(data[offset * 2:(offset + 1) * 2])
        register_values.append(value)
        key = f"0x{address:04X}"
        prior = MODBUS_REGISTERS.get(key, {})
        MODBUS_REGISTERS[key] = {
            "value": value,
            "unit": request["unit"],
            "function": request["function"],
            "samples": int(prior.get("samples", 0)) + 1,
            "updated": now,
        }
        log_kv("[MODBUS REGISTER]", transaction=transaction, address=key, value=value)
    _persist_modbus_registers()
    publish_powmr_live_block(request["address"], register_values)


def accept_local_telemetry_datagram(payload: bytes, source_ip: str) -> bool:
    if source_ip != LOCAL_TELEMETRY_SOURCE:
        return False
    try:
        message = json.loads(payload.decode("utf-8"))
        if not isinstance(message, dict):
            return False
        if message.get("kind") == "status":
            if message.get("available") is not False:
                return False
            channel = message.get("channel", "live")
            if channel in {"live", "all"}:
                set_local_telemetry_available(False)
            if channel in {"temperature", "all"}:
                set_temperature_telemetry_available(False)
            if channel not in {"live", "temperature", "all"}:
                return False
            log_kv("[LOCAL TELEMETRY OFFLINE]", source=source_ip, channel=channel)
            return True
        transaction = message["transaction"]
        address = message["address"]
        frame = base64.b64decode(message["frame"], validate=True)
    except (KeyError, TypeError, ValueError, UnicodeDecodeError, json.JSONDecodeError):
        return False
    frame_spec = {
        4501: (95, b"\x05\x03\x5a", range(3, 93, 2)),
        4546: (37, b"\x05\x03\x20", range(3, 35, 2)),
    }.get(address)
    if (
        not isinstance(transaction, str)
        or not transaction.isalnum()
        or not 1 <= len(transaction) <= 32
        or frame_spec is None
        or len(frame) != frame_spec[0]
        or frame[:3] != frame_spec[1]
        or not _valid_modbus_frame(frame)
    ):
        return False
    registers = [
        _decode_live_register(frame[offset:offset + 2])
        for offset in frame_spec[2]
    ]
    _state.LAST_TELEMETRY_TS = time.time()
    publish_powmr_live_block(address, registers)
    if address == 4501:
        set_local_telemetry_available(True)
    else:
        set_temperature_telemetry_available(True)
    log_kv("[LOCAL TELEMETRY]", source=source_ip, address=address, registers=len(registers))
    return True


def local_telemetry_listener() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener:
        listener.bind(("0.0.0.0", LOCAL_TELEMETRY_PORT))
        listener.settimeout(1.0)
        log(
            f"[LOCAL TELEMETRY] Listening on UDP {LOCAL_TELEMETRY_PORT} "
            f"for {LOCAL_TELEMETRY_SOURCE}",
            level="info",
        )
        while _state.RUNNING:
            try:
                payload, peer = listener.recvfrom(8192)
            except socket.timeout:
                continue
            except OSError as exc:
                if _state.RUNNING:
                    log(f"[LOCAL TELEMETRY ERROR] {exc}", level="error")
                return
            if not accept_local_telemetry_datagram(payload, peer[0]):
                log_kv("[LOCAL TELEMETRY REJECTED]", source=peer[0], bytes=len(payload))


class ArpSpoofer:
    def resolve_macs(self) -> None:
        global INV_MAC, RTR_MAC

        INV_MAC = norm_mac(INVERTER_MAC_CFG) or INV_MAC
        RTR_MAC = norm_mac(ROUTER_MAC_CFG) or RTR_MAC

        while _state.RUNNING and (not INV_MAC or not RTR_MAC):
            if not INV_MAC:
                INV_MAC = norm_mac(getmacbyip(INVERTER_IP))
            if not RTR_MAC:
                RTR_MAC = norm_mac(getmacbyip(ROUTER_IP))

            if not INV_MAC or not RTR_MAC:
                log("[ARP] Waiting for MAC addresses...", level="info")
                time.sleep(2)

        if _state.RUNNING:
            log(f"[ARP] Inverter MAC: {INV_MAC}", level="info")
            log(f"[ARP] Router MAC:   {RTR_MAC}", level="info")

    def run(self) -> None:
        self.resolve_macs()
        if not _state.RUNNING:
            return

        log(f"[ARP] Interception ACTIVE: {INVERTER_IP} <-> {ROUTER_IP}", level="info")

        while _state.RUNNING:
            try:
                send_layer2(Ether(dst=INV_MAC) / ARP(op=2, pdst=INVERTER_IP, psrc=ROUTER_IP, hwdst=INV_MAC), SNIFF_IFACE)
                send_layer2(Ether(dst=RTR_MAC) / ARP(op=2, pdst=ROUTER_IP, psrc=INVERTER_IP, hwdst=RTR_MAC), SNIFF_IFACE)
            except Exception as exc:
                log(f"[ARP ERROR] {exc}", level="error")

            time.sleep(2)


arp_spoofer = ArpSpoofer()

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_ACK = 0x10

def handle_inverter_tcp_packet(pkt) -> bool:
    """Returns True if packet should be forwarded to the cloud, False if absorbed."""
    flow_key = (pkt[IP].src, int(pkt[TCP].sport), pkt[IP].dst, int(pkt[TCP].dport))
    flags = int(pkt[TCP].flags)

    if flags & TCP_RST or flags & TCP_FIN:
        drop_flow(flow_key)
        return True
    if (flags & TCP_SYN) and not (flags & TCP_ACK):
        reset_flow(flow_key, initial_seq=int(pkt[TCP].seq) + 1)
        return True

    if Raw not in pkt:
        return True

    payload = bytes(pkt[Raw].load)
    if not payload:
        return True

    seq = int(pkt[TCP].seq)
    packets = append_stream_data(flow_key, seq, payload)
    if not packets:
        return True

    absorb = False
    for packet in packets:
        if LOG_PACKETS:
            ptype = mqtt_type_name(packet[0])
            log(
                f"[MQTT PACKET] {pkt[IP].src}:{int(pkt[TCP].sport)} -> "
                f"{pkt[IP].dst}:{int(pkt[TCP].dport)} type={ptype} len={len(packet)} "
                f"first16={packet[:16].hex()}"
            )

        if ((packet[0] >> 4) & 0x0F) == 3:
            topic, publish_payload = extract_publish_payload(packet)
            if topic is not None:
                tcp_injector.learn_dtu_from_topic(topic)
                count = SEEN_MQTT_TOPICS.get(topic, 0) + 1
                SEEN_MQTT_TOPICS[topic] = count
                if LOG_MQTT_TOPICS:
                    log_kv("[MQTT TOPIC]", topic=topic, seen_count=count, payload_len=len(publish_payload or b""))

            if tcp_injector.is_our_rpc_reply(topic, publish_payload):
                log("[TCP INJECTOR] Intercepted local RPC ACK from DTU; absorbed from cloud", level="info")
                absorb = True
                continue

            if LOG_PACKETS and topic is not None:
                log(f"[MQTT PUBLISH] topic={topic} payload_len={len(publish_payload or b'')}")
            if publish_payload and LOG_MQTT_PAYLOAD_PREVIEW:
                log_payload_preview("[MQTT PAYLOAD]", publish_payload, topic=topic)
            if publish_payload:
                record_modbus_response(publish_payload)
                SolarParser.parse_payload(publish_payload, source_topic=topic)

    return not absorb

def handle_cloud_tcp_packet(pkt) -> None:
    if Raw not in pkt:
        return

    payload = bytes(pkt[Raw].load)
    if not payload:
        return

    flow_key = (pkt[IP].src, int(pkt[TCP].sport), pkt[IP].dst, int(pkt[TCP].dport))
    seq = int(pkt[TCP].seq)
    packets = append_stream_data(flow_key, seq, payload)

    for packet in packets:
        if LOG_VERBOSE:
            ptype = mqtt_type_name(packet[0])
            log(
                f"[MQTT CLOUD PACKET] {pkt[IP].src}:{int(pkt[TCP].sport)} -> "
                f"{pkt[IP].dst}:{int(pkt[TCP].dport)} type={ptype} len={len(packet)} "
                f"first16={packet[:16].hex()}"
            )

        if ((packet[0] >> 4) & 0x0F) == 3:
            topic, publish_payload = extract_publish_payload(packet)
            if LOG_VERBOSE and topic is not None:
                log(f"[MQTT CLOUD PUBLISH] topic={topic} payload_len={len(publish_payload or b'')}")
            if publish_payload and LOG_MQTT_PAYLOAD_PREVIEW:
                log_payload_preview("[MQTT CLOUD PAYLOAD]", publish_payload, topic=topic)
            if publish_payload:
                record_modbus_request(publish_payload)

def packet_callback(pkt) -> None:
    global INV_MAC, RTR_MAC, LAST_PACKET_TS

    LAST_PACKET_TS = time.time()

    if IP not in pkt or Ether not in pkt:
        return

    src_mac = norm_mac(pkt[Ether].src)
    src_ip = pkt[IP].src
    dst_ip = pkt[IP].dst

    own_mac = resolve_own_mac()
    if own_mac and src_mac == own_mac:
        return

    if src_ip == INVERTER_IP and not INV_MAC:
        INV_MAC = src_mac
    if dst_ip == INVERTER_IP and not RTR_MAC:
        RTR_MAC = src_mac

    if LOG_VERBOSE and (src_ip == INVERTER_IP or dst_ip == INVERTER_IP):
        proto = "TCP" if TCP in pkt else ("UDP" if UDP in pkt else "OTHER")
        port = f":{pkt[TCP].dport}" if TCP in pkt else ""
        log(f"[X-RAY] {src_ip} ({src_mac}) -> {dst_ip}{port} [{proto}]")

    if src_ip == INVERTER_IP:
        if INV_MAC and src_mac != INV_MAC:
            return

        if src_mac:
            KNOWN_INVERTER_MACS.add(src_mac)

        if TCP in pkt and dst_ip == TARGET_HOST and int(pkt[TCP].dport) == TARGET_PORT:
            should_forward = True
            try:
                should_forward = handle_inverter_tcp_packet(pkt)
            except Exception as exc:
                log(f"[TCP PARSE ERROR] {exc}", level="error")

            if AUTO_INTERCEPT and RTR_MAC:
                try:
                    fwd_cloud, local_ack = tcp_injector.observe_inverter_packet(
                        pkt, absorb_reply=not should_forward
                    )
                    if local_ack is not None:
                        send_layer2(local_ack, SNIFF_IFACE)
                    if fwd_cloud:
                        fwd_pkt = Ether(dst=RTR_MAC) / pkt[IP]
                        send_layer2(fwd_pkt, SNIFF_IFACE)
                except Exception as exc:
                    log(f"[FWD ERROR] inverter->router {exc}", level="error")
            return

        proto = "TCP" if TCP in pkt else ("UDP" if UDP in pkt else "OTHER")
        port = int(pkt[TCP].dport) if TCP in pkt else (int(pkt[UDP].dport) if UDP in pkt else 0)
        bucket = f"{proto}:{port}" if port else proto
        DROPPED_NON_TARGET[bucket] = DROPPED_NON_TARGET.get(bucket, 0) + 1

        if FORWARD_ALL_INVERTER_TRAFFIC and AUTO_INTERCEPT and RTR_MAC:
            if own_mac and norm_mac(pkt[Ether].dst) == own_mac:
                try:
                    send_layer2(Ether(dst=RTR_MAC) / pkt[IP], SNIFF_IFACE)
                    DROPPED_NON_TARGET[bucket] -= 1
                except Exception as exc:
                    log(f"[FWD ERROR] inverter->router (non-broker) {exc}", level="error")
        return

    if dst_ip == INVERTER_IP:
        if RTR_MAC and src_mac != RTR_MAC:
            return

        if src_mac:
            KNOWN_ROUTER_MACS.add(src_mac)

        if TCP in pkt and src_ip == TARGET_HOST and int(pkt[TCP].sport) == TARGET_PORT:
            try:
                handle_cloud_tcp_packet(pkt)
            except Exception as exc:
                log(f"[CLOUD TCP PARSE ERROR] {exc}", level="error")

            if AUTO_INTERCEPT and INV_MAC:
                try:
                    tcp_injector.observe_server_packet(pkt)
                    fwd_pkt = Ether(dst=INV_MAC) / pkt[IP]
                    send_layer2(fwd_pkt, SNIFF_IFACE)
                except Exception as exc:
                    log(f"[FWD ERROR] router->inverter {exc}", level="error")
            return

        if AUTO_INTERCEPT and INV_MAC:
            try:
                fwd_pkt = Ether(dst=INV_MAC) / pkt[IP]
                send_layer2(fwd_pkt, SNIFF_IFACE)
            except Exception as exc:
                log(f"[FWD ERROR] router->inverter {exc}", level="error")

def handle_ha_control_command(control_name: str, command_value: str) -> None:
    reg_val: Optional[tuple[int, int]] = None
    state_optimistic: dict[str, object] = {}

    if control_name == "lcd_backlight":
        val = 1 if command_value.upper() == "ON" else 0
        reg_val = (5004, val)
        state_optimistic["lcd_back_lighting"] = "On" if val else "Off"
    elif control_name == "rgb_led":
        val = 1 if command_value.upper() == "ON" else 0
        reg_val = (5036, val)
        state_optimistic["led_pattern_switch"] = "On" if val else "Off"
    elif control_name == "output_source_priority":
        if command_value in OUTPUT_SOURCE_OPTIONS:
            val = OUTPUT_SOURCE_OPTIONS.index(command_value)
            reg_val = (5018, val)
            state_optimistic["working_mode"] = command_value
    elif control_name == "charger_source_priority":
        if command_value in CHARGER_SOURCE_OPTIONS:
            val = CHARGER_SOURCE_OPTIONS.index(command_value)
            reg_val = (5017, val)
            state_optimistic["charging_priority_order"] = command_value

    if reg_val is None:
        log(f"[CONTROL] Unknown command {control_name}={command_value}", level="warning")
        return

    res = tcp_injector.build_fc06_frame(reg_val[0], reg_val[1], INV_MAC, RTR_MAC)
    if res is None:
        log("[CONTROL] Cannot send FC06: TCP session with DTU is not active yet", level="warning")
        return

    frame, token = res
    try:
        send_layer2(frame, SNIFF_IFACE)
        log(
            f"[CONTROL] Sent FC06 reg={reg_val[0]} val={reg_val[1]} ({control_name}={command_value}, t={token})",
            level="info",
        )
        if state_optimistic:
            _state.update_state(state_optimistic)
            publish_grouped_state(state_optimistic)
    except Exception as exc:
        log(f"[CONTROL ERROR] {exc}", level="error")
def rpc_injector_loop() -> None:
    while _state.RUNNING:
        time.sleep(5)
        if not AUTO_INTERCEPT or not INV_MAC or not RTR_MAC:
            continue
        if not tcp_injector.active or not tcp_injector.dtu_id:
            continue
        if time.time() - tcp_injector.last_inject_ts < INJECT_INTERVAL_SEC:
            continue

        res = tcp_injector.build_injected_frame(INV_MAC, RTR_MAC)
        if res is not None:
            frame, token = res
            try:
                send_layer2(frame, SNIFF_IFACE)
                log(f"[TCP INJECTOR] Sent 3s poll RPC to DTU={tcp_injector.dtu_id} (t={token})", level="info")
            except Exception as exc:
                log(f"[TCP INJECTOR ERROR] {exc}", level="error")

PROCESS_START_TS = time.time()
_AVAILABILITY_ONLINE = True

def telemetry_is_fresh(now: Optional[float] = None) -> bool:
    now = now if now is not None else time.time()
    last = _state.LAST_TELEMETRY_TS
    if not last:
        return (now - PROCESS_START_TS) < TELEMETRY_TIMEOUT_SEC
    return (now - last) < TELEMETRY_TIMEOUT_SEC

def availability_watchdog_tick(now: Optional[float] = None) -> Optional[bool]:
    global _AVAILABILITY_ONLINE
    fresh = telemetry_is_fresh(now)
    if fresh == _AVAILABILITY_ONLINE:
        return None
    _AVAILABILITY_ONLINE = fresh
    publish_availability(fresh)
    log(
        "[HEALTH] Telemetry resumed; sensors available again"
        if fresh
        else f"[HEALTH] No decoded telemetry for {TELEMETRY_TIMEOUT_SEC}s; marking sensors unavailable",
        level="info" if fresh else "warning",
    )
    return fresh

def health_logger() -> None:
    ticks = 0
    while _state.RUNNING:
        time.sleep(10)
        try:
            availability_watchdog_tick()
        except Exception as exc:
            log(f"[HEALTH ERROR] {exc}", level="error")

        ticks += 1
        if ticks % 3:
            continue

        age = time.time() - LAST_PACKET_TS if LAST_PACKET_TS else -1
        if age < 0:
            log("[HEALTH] No packets captured yet", level="info")
        else:
            inv_list = sorted(x for x in KNOWN_INVERTER_MACS if x)
            rtr_list = sorted(x for x in KNOWN_ROUTER_MACS if x)
            dropped = {k: v for k, v in sorted(DROPPED_NON_TARGET.items()) if v > 0}
            extra = f"; dropped_non_broker={dropped}" if dropped else ""
            log(
                f"[HEALTH] Last packet seen {int(age)}s ago; inverter_macs={inv_list}; "
                f"router_macs={rtr_list}{extra}",
                level="info",
            )

def restore_arp() -> None:
    if not (AUTO_INTERCEPT and INV_MAC and RTR_MAC):
        return
    try:
        for _ in range(5):
            send_layer2(
                Ether(dst=INV_MAC)
                / ARP(op=2, psrc=ROUTER_IP, hwsrc=RTR_MAC, pdst=INVERTER_IP, hwdst=INV_MAC),
                SNIFF_IFACE,
            )
            send_layer2(
                Ether(dst=RTR_MAC)
                / ARP(op=2, psrc=INVERTER_IP, hwsrc=INV_MAC, pdst=ROUTER_IP, hwdst=RTR_MAC),
                SNIFF_IFACE,
            )
            time.sleep(0.2)
        log("[ARP] Restored both peers to their real MAC addresses", level="info")
    except Exception as exc:
        log(f"[ARP] Could not restore ARP caches: {exc}", level="error")

def shutdown(*_args) -> None:
    global sniffer

    if not _state.RUNNING:
        return

    _state.RUNNING = False

    try:
        if sniffer is not None:
            sniffer.stop()
    except Exception:
        pass

    restore_arp()

    try:
        publish_availability(False)
        set_local_telemetry_available(False)
        set_temperature_telemetry_available(False)
        client.disconnect()
        client.loop_stop()
    except Exception:
        pass

    log("[Bridge] Stopped")

def log_startup_configuration() -> None:
    log(f"--- Siseli Inverter Bridge {VERSION} ---")
    log(f"[Config] INVERTER_IP={INVERTER_IP} ROUTER_IP={ROUTER_IP}")
    log(f"[Config] TARGET={TARGET_HOST}:{TARGET_PORT} MQTT={MQTT_HOST}:{MQTT_PORT}")
    log(f"[Config] AUTO_INTERCEPT={AUTO_INTERCEPT}")
    log(f"[Config] INVERTER_COUNT={INVERTER_COUNT}")
    log(f"[Config] BATTERY_COUNT={BATTERY_COUNT} BATTERY_CAPACITY_PER_BATTERY_AH={BATTERY_CAPACITY_PER_BATTERY_AH}")
    log(f"[Config] DEVICE_NAME={DEVICE_NAME} MANUFACTURER={MANUFACTURER}")
    log(f"[Config] STATE_TOPIC={STATE_TOPIC}")
    log(f"[Config] SNIFF_IFACE={SNIFF_IFACE or 'auto'}")
    log(f"[Config] DEBUG_FLAGS={list(ACTIVE_DEBUG_FLAGS) or 'none'}")

def install_signal_handlers() -> None:
    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)

if __name__ == "__main__":
    from .config import validate_config
    validate_config()
    install_signal_handlers()
    load_cached_state()
    log_startup_configuration()

    for key in SENSORS.keys():
        _state.LAST_STATE.setdefault(key, None)

    register_control_handler(handle_ha_control_command)
    start_mqtt()
    threading.Thread(target=local_telemetry_listener, daemon=True).start()

    if AUTO_INTERCEPT:
        threading.Thread(target=arp_spoofer.run, daemon=True).start()
        wait_start = time.time()
        while _state.RUNNING and time.time() - wait_start < 15 and (not INV_MAC or not RTR_MAC):
            time.sleep(1)
    else:
        INV_MAC = norm_mac(INVERTER_MAC_CFG)
        RTR_MAC = norm_mac(ROUTER_MAC_CFG)
        log("[ARP] AUTO_INTERCEPT disabled; relying on existing network redirection")

    threading.Thread(target=rpc_injector_loop, daemon=True).start()
    threading.Thread(target=health_logger, daemon=True).start()

    sniff_kwargs = {
        "filter": f"ip host {INVERTER_IP}",
        "prn": packet_callback,
        "store": False,
    }
    if SNIFF_IFACE:
        sniff_kwargs["iface"] = SNIFF_IFACE

    sniffer = AsyncSniffer(**sniff_kwargs)
    sniffer.start()
    log("[Bridge] Sniffer started", level="info")

    try:
        while _state.RUNNING:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        shutdown()

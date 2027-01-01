"""Binary Modbus FC03 block decoder for RWB1-family PowMr firmware.

Register map cross-verified between two independent sources:
  - balbeska26/PowMr-easun--rwb1-esphome BLE dump (POW-HVM4.2K-24V-E,
    firmware U1 11 40, [OK] register tables);
  - live MQTT captures (CAPTURE_MODBUS in captures.py): CRC16 verified,
    values correlated with the official PowMr app and the LCD P-program table.

Both sources agree on every overlapping register.

Framing: [slave 0x05][func 0x03][byte count][N register bytes][CRC16],
16-bit words in little-endian byte order on the wire.

Entity keys intentionally REUSE existing SENSORS entries (P-labeled settings,
grid/load/battery telemetry) so no discovery churn occurs. Registers without
a verified meaning are published as reg_<n>_raw diagnostics -- a value is
never published under a guessed name.

Correction history (do not silently revert):
  4517 is NOT the DC-DC temperature. The value is static at 22.0 across load
  changes and matches the app setting "Dual output turn off voltage point".
  Live temperature comes from 4557. Verified against the app 2026-12-28.
"""

WORKING_STATE = {
    0: "Power On",
    1: "Test",
    2: "Stand By",
    3: "Invert",
    4: "Line",
    5: "Bypass",
    6: "Fault",
    7: "ShutDown",
}

P16_ENUM = {0: "Solar first (CSO)", 1: "Solar and Utility (SNU)", 2: "Only Solar (OSO)"}
P01_ENUM = {0: "USB", 1: "SUB", 2: "SBU", 3: "MKS"}
P03_ENUM = {0: "Appliances (90-280 V)", 1: "UPS (170-280 V)"}
P05_ENUM = {0: "AGM", 1: "FLD", 2: "USE", 3: "LIB", 4: "LIB-485"}
CHARGER_STATUS = {0: "Off", 1: "Idle", 2: "Active", 10: "Battery Not Connected", 11: "No Battery"}

#: Which register each binary block starts at. Word i of the block is
#: register start + i.
BLOCK_START_REGISTERS = {
    "PS4Z": 4501,  # 21 regs: operational telemetry (4501-4521)
    "hIg6": 4521,  # 8 regs: rated power + passport (4521-4528; 4521 overlaps)
    "Sgx0": 4536,  # 29 regs: settings + status (4536-4564)
    "zsui": 4553,  # dedicated single-register poll of the binary flag word
    "yoMY": 4565,  # 20 regs: 4565-4584, all zero on 1-MPPT models
}

REGISTER_COUNTS = {"PS4Z": 21, "hIg6": 8, "Sgx0": 29, "yoMY": 20, "zsui": 1}

#: register -> (scale, SENSORS key). scale=1 keeps the integer word;
#: scale=None means the value goes through ENUM_OVERRIDES (text entities).
REGISTER_SPECS = {
    4501: (None, "status_code"),
    4502: (0.1, "grid_v"),
    4503: (0.1, "grid_hz"),
    4504: (0.1, "pv_v"),
    4505: (1, "pv_w"),
    4506: (0.1, "bat_v"),
    4507: (1, "bat_cap"),
    # 4508: observed reading 1 A with NO battery connected, while the app shows
    # 0 A charge current. Mapping unconfirmed -- left raw until verified on a
    # live battery session. 4509 (discharge) agreed with the app (0 A).
    4509: (1, "dischg_current"),
    4510: (0.1, "out_v"),
    4511: (0.1, "out_hz"),
    4512: (1, "apparent_va"),
    4513: (1, "load_w"),
    4514: (1, "load_pct"),
    # 4515/4516: NOT PV2 on 1-MPPT models (see BLE doc section 6); raw only.
    4517: (0.1, "dual_output_turn_off_voltage_v"),  # NOT a temperature (see module docstring)
    4521: (1, "rated_power_w"),
    4522: (1, "nominal_apparent_power_va"),
    4523: (1, "nominal_output_voltage_v"),
    4524: (1, "nominal_output_current_a"),
    4525: (0.1, "nominal_battery_voltage_v"),
    4526: (1, "nominal_grid_voltage_v"),
    4527: (0.1, "nominal_output_frequency_hz"),
    4528: (1, "nominal_grid_current_a"),
    4536: (None, "charging_priority_order"),
    4537: (None, "working_mode"),
    4538: (None, "mains_input_range"),
    4539: (None, "battery_type"),
    4540: (None, "output_set_frequency"),
    4541: (1, "maximum_total_charging_current_a"),
    4542: (1, "output_set_voltage"),
    4543: (1, "max_utility_charge_current_a"),
    4544: (0.1, "return_to_mains_mode_voltage_v"),
    4545: (0.1, "return_to_battery_mode_voltage_v"),
    4546: (0.1, "strong_charging_voltage_v"),
    4547: (0.1, "float_charging_voltage_v"),
    4548: (0.1, "low_electric_lock_voltage_v"),
    4549: (0.1, "battery_equalization_voltage_v"),
    4550: (1, "equalization_time"),
    4551: (1, "equalization_overtime"),
    4552: (1, "equalization_interval"),
    4553: (1, "status_flags_4553_raw"),
    4554: (1, "status_flags_4554_raw"),
    4555: (None, "charger_status"),
    4557: (1, "inverter_temperature_c"),
}

ENUM_OVERRIDES = {
    4501: lambda v: WORKING_STATE.get(v, f"code_{v}"),
    4536: lambda v: P16_ENUM.get(v, f"code_{v}"),
    4537: lambda v: P01_ENUM.get(v, f"code_{v}"),
    4538: lambda v: P03_ENUM.get(v, f"code_{v}"),
    4539: lambda v: P05_ENUM.get(v, f"code_{v}"),
    # 4540 stores 50 Hz as 0 / 60 Hz as 1 per the BLE reference map.
    4540: lambda v: 50 if v == 0 else (60 if v == 1 else v),
    4555: lambda v: CHARGER_STATUS.get(v, f"code_{v}"),
}

#: Verified 4553 bit layout (BLE doc section 3.4, dump 2026-12-25, Line Mode):
#: 0x0560 = 0x0400 | 0x0100 | 0x0040 | 0x0020.
FLAG_BITS = {
    "on_battery": 0x0010,
    "grid_active": 0x0100,   # grid relay closed
    "load_enabled": 0x0040,
}

RAW_REGISTER_NUMBERS = frozenset(
    start + offset
    for name, start in BLOCK_START_REGISTERS.items()
    for offset in range(REGISTER_COUNTS[name])
) - frozenset(REGISTER_SPECS)


def crc16_modbus(data: bytes) -> int:
    """CRC-16/MODBUS (poly 0xA001), as used by Modbus RTU."""
    crc = 0xFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0xA001
            else:
                crc >>= 1
    return crc


def is_fc03_response(data: bytes) -> bool:
    """True for a well-formed Modbus FC03 response frame from slave 0x05."""
    if len(data) < 7 or data[0] != 0x05 or data[1] != 0x03:
        return False
    count = data[2]
    if count % 2 != 0 or len(data) != 5 + count:
        return False
    return crc16_modbus(data[:-2]) == int.from_bytes(data[-2:], "little")


def decode_registers(data: bytes) -> list:
    """Register words in little-endian wire order."""
    count = data[2]
    return [int.from_bytes(data[3 + i * 2:5 + i * 2], "little") for i in range(count // 2)]


def decode_modbus_blocks(blocks: dict) -> dict:
    """Return state keys for FC03-shaped blocks. Non-FC03 blocks are ignored."""
    state = {}
    for name, data in blocks.items():
        if not is_fc03_response(data):
            continue
        start = BLOCK_START_REGISTERS.get(name)
        if start is None:
            continue
        words = decode_registers(data)
        for offset, word in enumerate(words):
            register = start + offset
            spec = REGISTER_SPECS.get(register)
            if spec is None:
                state[f"reg_{register}_raw"] = word
                continue
            scale, key = spec
            override = ENUM_OVERRIDES.get(register)
            if override is not None:
                state[key] = override(word)
            elif scale == 1:
                state[key] = word
            else:
                state[key] = round(word * scale, 1)
        if name == "Sgx0" and len(words) > 17:
            flags = words[17]
            for key, bit in FLAG_BITS.items():
                state[key] = "On" if flags & bit else "Off"
    return state

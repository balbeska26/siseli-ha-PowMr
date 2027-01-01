"""Tests for the binary Modbus FC03 block decoder (RWB1 / PowMr).

All golden values come from CAPTURE_MODBUS -- real bytes captured from the
wire on 2026-12-28 and cross-verified against the official PowMr app and the
balbeska26/PowMr-easun--rwb1-esphome BLE register map. These are not
synthetic fixtures.
"""

from siseli_bridge.captures import CAPTURE_MODBUS, EXPECTED_MODBUS_WORDS
from siseli_bridge.modbus_blocks import (
    decode_modbus_blocks,
    decode_registers,
    is_fc03_response,
)


def test_all_captured_fc03_frames_valid():
    for name, data in CAPTURE_MODBUS.items():
        assert is_fc03_response(data), f"{name}: CRC/framing mismatch"


def test_golden_words_match_capture():
    for name, data in CAPTURE_MODBUS.items():
        assert decode_registers(data) == EXPECTED_MODBUS_WORDS[name], name


def test_telemetry_block_ps4z():
    state = decode_modbus_blocks({"PS4Z": CAPTURE_MODBUS["PS4Z"]})
    assert state["status_code"] == "Line"          # 4501 = 4
    assert state["grid_v"] == 222.5                # 4502 = 2225
    assert state["grid_hz"] == 50.0                # 4503 = 500
    assert state["pv_v"] == 0.0                    # 4504
    assert state["pv_w"] == 0                      # 4505
    assert state["bat_v"] == 3.3                   # 4506 = 33, idle no-battery value
    assert state["bat_cap"] == 0                   # 4507
    assert state["reg_4508_raw"] == 1              # unmapped: 1 A with no battery, app shows 0
    assert state["dischg_current"] == 0            # 4509
    assert state["out_v"] == 222.5                 # 4510
    assert state["out_hz"] == 50.0                 # 4511
    assert state["apparent_va"] == 378             # 4512
    assert state["load_w"] == 355                  # 4513
    assert state["load_pct"] == 9                  # 4514
    assert state["reg_4518_raw"] == 11405          # unknown, likely runtime
    assert state["rated_power_w"] == 4200          # 4521 (also in hIg6)


def test_settings_block_sgx0_matches_app():
    state = decode_modbus_blocks({"Sgx0": CAPTURE_MODBUS["Sgx0"]})
    assert state["charging_priority_order"] == "Only Solar (OSO)"  # 4536 = 2, app: OSO
    assert state["working_mode"] == "MKS"                          # 4537 = 3 (app shows numeric 3)
    assert state["mains_input_range"] == "Appliances (90-280 V)"   # 4538 = 0, app: APL
    assert state["battery_type"] == "AGM"                          # 4539 = 0
    assert state["output_set_frequency"] == 50                     # 4540 = 0
    assert state["maximum_total_charging_current_a"] == 40         # 4541, app: 40 A
    assert state["output_set_voltage"] == 230                      # 4542
    assert state["max_utility_charge_current_a"] == 2              # 4543, app: 2 A (user-confirmed)
    assert state["return_to_mains_mode_voltage_v"] == 24.0         # 4544
    assert state["return_to_battery_mode_voltage_v"] == 27.0       # 4545
    assert state["strong_charging_voltage_v"] == 28.2              # 4546
    assert state["float_charging_voltage_v"] == 27.0               # 4547
    assert state["low_electric_lock_voltage_v"] == 20.0            # 4548
    assert state["battery_equalization_voltage_v"] == 29.2         # 4549
    assert state["equalization_time"] == 60                        # 4550
    assert state["equalization_overtime"] == 120                   # 4551
    assert state["equalization_interval"] == 30                    # 4552
    assert state["status_flags_4553_raw"] == 1376                  # 0x0560
    assert state["charger_status"] == "Battery Not Connected"      # 4555 = 10
    assert state["inverter_temperature_c"] == 14                   # 4557, app: 14 C


def test_flag_bits_from_4553():
    state = decode_modbus_blocks({"Sgx0": CAPTURE_MODBUS["Sgx0"]})
    assert state["on_battery"] == "Off"            # 0x0010 clear in 0x0560
    assert state["grid_active"] == "On"            # 0x0100 set
    assert state["load_enabled"] == "On"           # 0x0040 set


def test_passport_block_hig6():
    state = decode_modbus_blocks({"hIg6": CAPTURE_MODBUS["hIg6"]})
    assert state["nominal_apparent_power_va"] == 4200
    assert state["nominal_output_voltage_v"] == 230
    assert state["nominal_output_current_a"] == 18
    assert state["nominal_battery_voltage_v"] == 24.0
    assert state["nominal_grid_voltage_v"] == 230
    assert state["nominal_output_frequency_hz"] == 50.0
    assert state["nominal_grid_current_a"] == 18


def test_4517_is_a_setting_not_a_temperature():
    state = decode_modbus_blocks({"PS4Z": CAPTURE_MODBUS["PS4Z"]})
    assert state["dual_output_turn_off_voltage_v"] == 22.0  # app: 22 V, static
    assert "inverter_temperature_c" not in state            # 4557 lives in Sgx0 only


def test_uncovered_gaps_and_raw_registers():
    state = decode_modbus_blocks(CAPTURE_MODBUS)
    # Registers 4529-4535 are covered by NO block (hIg6 ends at 4528,
    # Sgx0 starts at 4536): they must not appear in state.
    for register in range(4529, 4536):
        assert f"reg_{register}_raw" not in state
    # yoMY covers 4565-4584, all zeros on this 1-MPPT model.
    assert state["reg_4565_raw"] == 0
    assert state["reg_4584_raw"] == 0
    # zsui re-polls 4553: same flag word, same value.
    assert state["status_flags_4553_raw"] == 1376

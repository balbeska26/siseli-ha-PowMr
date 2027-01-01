# Карта регистров и протокола MQTT — PowMr RWB1 (POW-HVM4.2K-24V-E)

**Версия карты v5.1** — с учётом Batch Read / dev_rpc_update,
подтверждённых логов на железе и сверки с текущей реализацией `rwb1_ble`.

---

## Правки относительно исходной v5.0

1. Раздел 2 (hlg6): исправлен диапазон — было `4521–4528, 8 слов`, стало `4522–4528, 7 слов` (4521 — дубль с PS4Z, опрашивается только в блоке 4501).
2. Раздел 2 расширен до фактически опрашиваемого `4522–4551 (30 слов)`: в него входят hlg6 (4522–4528), недокументированные 4529–4534, битовая маска 4535 и часть Sgx0 (4536–4551).
3. 4529–4534 явно обозначены как не документированные (в исходной карте отсутствовали вовсе).
4. 4535: уточнено, что маска приходит в опросе #2 как `w[13]` (а не только по RPC). Указан резервный бит `0x0002` (в маске не используется).
5. 4536 (P16): добавлен код `3 → OSO` (подтверждено логами).
6. 4537 (P01): явно указано, что это `output_source_priority` (сенсор в HA), а не 4520. Коды 0/1/2/3 подтверждены на железе.
7. 4520: явно указано, что это `pv_access_flag` (флаг наличия PV), не `output_source_priority`.
8. Раздел 4 (Sgx0): 4536–4564 разбит по фактическому опросу: `4536–4551` (опрос #2), `4552–4557` (опрос #3), `4558–4564` (не опрашивается; 4560 и 4561 — целевые для `grid_connected_switch` и `led_pattern_switch`).
9. Добавлен раздел 0 — таблица опрос-блоков (Hex старт, счётчик, диапазон).
10. Уточнения в разделе 6 (`zsui` / `yoMY`): 4553 уже входит в опрос #3, отдельный опрос `zsui` не нужен; `yoMY` в текущей реализации не опрашивается (допустимо для 1-MPPT).
11. В разделе 7 уточнено: команда FC06 `5004` (подсветка) влияет на бит `0x0004` регистра 4535, а `5034` (сеть) — на 4560, `5036` (RGB) — на 4561 (оба инверсные).

---

## 0. Опрос-блоки (текущая реализация)

| # | Старт (Hex) | Слов | Диапазон | Что покрывает |
|---|-------------|------|----------|---------------|
| 1 | `0x1195` (4501) | 21 | 4501–4521 | PS4Z — оперативная телеметрия |
| 2 | `0x11AA` (4522) | 30 | 4522–4551 | hlg6 (4522–4528) + недокументированные (4529–4534) + 4535 (маска) + Sgx0 часть (4536–4551) |
| 3 | `0x11C8` (4552) | 6 | 4552–4557 | Sgx0 часть (4552–4557) |
| — | `0x11D0` (4560) | 2 | 4560–4561 | **не опрашивается** — целевые для `grid_connected_switch` / `led_pattern_switch` |

Регистры 4558–4559, 4562–4564, 4565–4584 в текущей реализации не опрашиваются.

Параметры протокола:
- Модель и прошивка: PowMr POW-HVM4.2K-24V-E (семейство RWB1, CPU U1 11 40, сборка 11405).
- MQTT-топики DTU: периодическая телеметрия `dtu/<ID>/pub/event/dev_prop_post` (раз в 5 мин), ответы на запись `dev_rpc_reply`, пакетное чтение `dtu/<ID>/pub/event/dev_rpc_update`.
- Фрейминг Modbus RTU: Slave `0x05`, чтение FC03 (`0x03`), запись FC06 (`0x06`).
- Порядок байт: в блоках `dev_prop_post` 16-битные слова передаются в Little-Endian (Lo Hi); в одиночных ответах `dev_rpc_update` — преимущественно Big-Endian (Hi Lo), кроме легаси-регистров 4517 и 4535 (Little-Endian).

---

## 1. Блок PS4Z — Оперативная телеметрия (4501–4521, 21 слово / 42 байта, опрос #1)

| Рег. | Смещ. | Масштаб | Ключ в HA (SENSORS) | Поле в приложении | Описание и статус проверки |
|------|-------|---------|---------------------|-------------------|-----------------------------|
| 4501 | 0 | Enum | status_code | Working State | [OK] 0:Power On, 1:Test, 2:Stand By, 3:Invert, 4:Line, 5:Bypass, 6:Fault, 7:ShutDown |
| 4502 | 1 | × 0.1 | grid_v | AC Input Voltage | [OK] Входное напряжение сети (V) |
| 4503 | 2 | × 0.1 | grid_hz | AC Input Frequency | [OK] Входная частота сети (Hz) |
| 4504 | 3 | × 0.1 | pv_v | PV Input Voltage | [OK] Напряжение солнечных панелей PV1 (V) |
| 4505 | 4 | × 1 | pv_w | PV Input Power | [OK] Мощность солнечных панелей PV1 (W) |
| 4506 | 5 | × 0.1 | bat_v | Battery Voltage | [OK] Напряжение АКБ (V); без АКБ показывает ~3.2 V |
| 4507 | 6 | × 1 | bat_cap | Battery Capacity | [OK] Уровень заряда АКБ (%) |
| 4508 | 7 | × 1 | reg_4508_raw | Battery Charging Current | [~] Ток заряда АКБ (A); без АКБ может показывать 1 A |
| 4509 | 8 | × 1 | dischg_current | Battery Discharge Current | [OK] Ток разряда АКБ (A) |
| 4510 | 9 | × 0.1 | out_v | Output Voltage | [OK] Выходное напряжение инвертора (V) |
| 4511 | 10 | × 0.1 | out_hz | Output Frequency | [OK] Выходная частота (Hz) |
| 4512 | 11 | × 1 | apparent_va | Output Apparent Power | [OK] Полная выходная мощность нагрузки (VA) |
| 4513 | 12 | × 1 | load_w | Output Active Power | [OK] Активная выходная мощность нагрузки (W) |
| 4514 | 13 | × 1 | load_pct | Load Percentage | [OK] Процент загрузки инвертора (%) |
| 4515 | 14 | × 1 | reg_4515_raw | — | [~] Дубль процента нагрузки (совпадает с 4514). **НЕ PV2** |
| 4516 | 15 | × 1 | reg_4516_raw | — | [RAW] Резерв / ток PV2 (на 1-MPPT моделях 0). **НЕ мощность PV2** |
| 4517 | 16 | × 0.1 | dual_output_turn_off_voltage_v | Dual output turn off voltage | [OK] Порог отключения второго выхода (22.0 V) |
| 4518 | 17 | Code | main_cpu_version | Main CPU Version | [~] Версия прошивки CPU (11405 → U1 11 40) |
| 4519 | 18 | Code | fault_code | Fault Code | [RAW] Код текущей аварии (0 = ошибок нет) |
| 4520 | 19 | Flag | pv_access_flag | Photovoltaic access flag | [OK] Наличие напряжения на входе PV > 0 V (1 даже при 37.8 V). **Не output_source_priority** |
| 4521 | 20 | × 1 | rated_power_w | Nominal Active Power | [OK] Номинальная мощность (4200 W); дубль hlg6[0] |

---

## 2. Блок hlg6 + недокументированные + 4535 + часть Sgx0 (4522–4551, 30 слов / 60 байт, опрос #2)

**Заголовок исправлен**: было `4521–4528, 8 слов` → фактически опрашивается `4522–4551, 30 слов`. 4521 остаётся в PS4Z (опрос #1).

### 2.1. hlg6 — паспортные (4522–4528, 7 слов)

| Рег. | w[i] | Масштаб | Ключ в HA (SENSORS) | Поле в приложении | Описание и статус проверки |
|------|------|---------|---------------------|-------------------|-----------------------------|
| 4522 | w[0] | × 1 | nominal_apparent_power_va | Nominal Apparent Power | [OK] Номинальная полная мощность (4200 VA) |
| 4523 | w[1] | × 1 | nominal_output_voltage_v | Nominal Output Voltage | [OK] Номинальное выходное напряжение (230 V) |
| 4524 | w[2] | × 1 | nominal_output_current_a | Nominal Output Current | [OK] Номинальный выходной ток (18 A) |
| 4525 | w[3] | × 0.1 | nominal_battery_voltage_v | Nominal Battery Voltage | [OK] Номинальное напряжение батареи (24.0 V) |
| 4526 | w[4] | × 1 | nominal_grid_voltage_v | Nominal AC Voltage | [OK] Номинальное напряжение сети (230 V) |
| 4527 | w[5] | × 0.1 | nominal_output_frequency_hz | Nominal Output Frequency | [OK] Номинальная выходная частота (50.0 Hz) |
| 4528 | w[6] | × 1 | nominal_grid_current_a | Nominal Grid Current | [OK] Номинальный входной ток сети (18 A) |

### 2.2. Недокументированные (4529–4534, 6 слов)

| Рег. | w[i] | Масштаб | Ключ в HA | Описание |
|------|------|---------|-----------|----------|
| 4529 | w[7] | — | reg_4529_raw | [RAW] В PDF не документирован. В коде трактуется как `battery_pieces` — источник эмпирический, не подтверждён картой |
| 4530 | w[8] | — | reg_4530_raw | [RAW] В PDF не документирован. В коде из него по биту 0x0100 извлекается `grid_connected_switch` — **источник неверный** (см. 4560) |
| 4531 | w[9] | — | reg_4531_raw | [RAW] В PDF не документирован |
| 4532 | w[10] | — | reg_4532_raw | [RAW] В PDF не документирован |
| 4533 | w[11] | — | reg_4533_raw | [RAW] В PDF не документирован |
| 4534 | w[12] | — | reg_4534_raw | [RAW] В PDF не документирован |

### 2.3. 4535 — битовая маска P-меню (w[13])

| Рег. | w[i] | Бит | Ключ в HA (SENSORS) | Описание |
|------|------|-----|---------------------|----------|
| 4535 | w[13] | 0x0001 | buzzer_function | [OK] Зуммер (P18): 1 = On, 0 = Off |
| 4535 | w[13] | ~~0x0002~~ | резерв | В маске не используется |
| 4535 | w[13] | 0x0004 | lcd_back_lighting | [OK] Подсветка ЖК-экрана (P20): 1 = On, 0 = Off (упр. рег. 5004) |
| 4535 | w[13] | 0x0008 | overload_restart_function | [OK] Автоперезапуск при перегрузке (P06): 1 = On, 0 = Off |
| 4535 | w[13] | 0x0010 | over_temperature_restart_function | [OK] Автоперезапуск при перегреве (P07): 1 = On, 0 = Off |
| 4535 | w[13] | 0x0020 | beep_on_primary_source_fail | [OK] Сигнал при пропадании сети (P22): 1 = On, 0 = Off |
| 4535 | w[13] | 0x0040 | automatic_return_to_first_page | [OK] Автовозврат на главный экран (P19): 1 = On, 0 = Off |
| 4535 | w[13] | 0x0080 | overload_to_bypass_function | [OK] Переход на байпас при перегрузке (P23): 1 = On, 0 = Off |
| 4535 | w[13] | 0x0100 | record_fault_code | [OK] Запись кодов ошибок (P25): 1 = On, 0 = Off |
| 4535 | w[13] | 0x0200 | battery_equalization_mode | [OK] Режим выравнивания АКБ (P30): 1 = Enable, 0 = Disable |

> **Примечание**: 4535 приходит в опросе #2 (слово `w[13]`), а также доступен через RPC (`dev_rpc_reply` / `dev_rpc_update`, Little-Endian). Пример: `24 01` = `0x0124` = 292 → установлены биты 0x0004 (подсветка) + 0x0020 (beep on source fail) + 0x0100 (record fault code).

### 2.4. Sgx0 (часть) — 4536–4551, 16 слов

| Рег. | w[i] | Масштаб | Ключ в HA (SENSORS) | Параметр в приложении | Описание и статус проверки |
|------|------|---------|---------------------|-----------------------|-----------------------------|
| 4536 | w[14] | Enum | charging_priority_order | Charger Source Priority (P16) | [OK] **0: CSO, 1: SNU, 2/3: OSO** (код 3 подтверждён логами) |
| 4537 | w[15] | Enum | output_source_priority | Output Source Priority (P01) | [OK] **0: USB, 1: SUB, 2: SBU, 3: MKS** (подтверждено на железе) |
| 4538 | w[16] | Enum | mains_input_range | Mains Input Range (P03) | [OK] 0: Appliances (90–280 V / APL), 1: UPS |
| 4539 | w[17] | Enum | battery_type | Battery Type (P05) | [OK] 0: AGM, 1: FLD, 2: USE, 3: LIB, 4: LIB-485 |
| 4540 | w[18] | Enum | output_set_frequency | Output Set Frequency (P09) | [OK] 0 → 50 Hz, 1 → 60 Hz |
| 4541 | w[19] | × 1 | maximum_total_charging_current_a | Max Total Charge Current (P02) | [OK] Максимальный общий ток заряда (40 A) |
| 4542 | w[20] | × 1 | output_set_voltage | Output Set Voltage (P10) | [OK] Выходное напряжение (230 V) |
| 4543 | w[21] | × 1 | max_utility_charge_current_a | Utility charge current (P11) | [OK] Макс. ток заряда от сети (2 A) |
| 4544 | w[22] | × 0.1 | return_to_mains_mode_voltage_v | SBU returns mains voltage (P12) | [OK] Порог возврата на сеть (24.0 V) |
| 4545 | w[23] | × 0.1 | return_to_battery_mode_voltage_v | SBU returns battery voltage (P13) | [OK] Порог возврата на батарею (27.0 V) |
| 4546 | w[24] | × 0.1 | strong_charging_voltage_v | Bulk Charging Voltage (P26) | [OK] Напряжение основного заряда (28.2 V) |
| 4547 | w[25] | × 0.1 | float_charging_voltage_v | Float Charging Voltage (P27) | [OK] Напряжение поддерживающего заряда (27.0 V) |
| 4548 | w[26] | × 0.1 | low_electric_lock_voltage_v | Low voltage shutdown (P29) | [OK] Напряжение отключения АКБ (20.0 V) |
| 4549 | w[27] | × 0.1 | battery_equalization_voltage_v | Battery Equalization Voltage (P31) | [OK] Напряжение выравнивания АКБ (29.2 V) |
| 4550 | w[28] | × 1 | equalization_time | Battery Equalization Time (P33) | [OK] Длительность выравнивания (60 min) |
| 4551 | w[29] | × 1 | equalization_overtime | Battery Equalization Timeout (P34) | [OK] Тайм-аут выравнивания (120 min) |

---

## 3. Sgx0 (часть) — 4552–4557 (6 слов, опрос #3)

| Рег. | w[i] | Масштаб | Ключ в HA (SENSORS) | Параметр в приложении | Описание и статус проверки |
|------|------|---------|---------------------|-----------------------|-----------------------------|
| 4552 | w[0] | × 1 | equalization_interval | Battery Equalization Interval (P35) | [OK] Интервал выравнивания (30 day) |
| 4553 | w[1] | Bitmask | status_flags_4553_raw | Grid State / PV / Load / Relay | [OK] День: 0x1564, вечер (PV 37.8 V): 0x0560. Биты: 0x0004 MPPT charge active, 0x0010 on_battery, 0x0040 load_enabled, 0x0100 grid_active, 0x0400 mains_conn, 0x1000 pv_working |
| 4554 | w[2] | Bitmask | status_flags_4554_raw | PV active / Dual output | [OK] Бит 0x0002: солнечная генерация активна (день = 2, вечер = 0) |
| 4555 | w[3] | Enum | charger_status | BatState / Charger Status | [OK] 0:Off, 1:Idle, 2:Active, 10:Battery Not Connected (без PV), 11:No Battery (с PV) |
| 4556 | w[4] | Flag | start_balancing_immediately | Start balancing immediately | [~] Немедленная балансировка (0 = disable, 1 = enable) |
| 4557 | w[5] | × 1 | inverter_temperature_c | NTC maximum temperature | [OK] Максимальная температура NTC-датчиков (15–20 °C) |

---

## 4. Sgx0 (не опрашиваемая часть) — 4558–4564

| Рег. | Масштаб | Ключ в HA (SENSORS) | Описание и статус проверки |
|------|---------|---------------------|-----------------------------|
| 4558 | — | reg_4558_raw | [RAW] Резерв (0) |
| 4559 | — | reg_4559_raw | [RAW] Резерв (0) |
| 4560 | Flag | grid_connected_switch | [OK] **Инверсный** флаг подмешивания/отдачи в сеть: 0 = ON, 1 = OFF. **Целевой источник для сенсора `grid_connected_switch`** (упр. рег. 5034) |
| 4561 | Flag | led_pattern_switch | [OK] **Инверсный** флаг RGB-подсветки: 0 = ON, 1 = OFF. **Целевой источник для `led_pattern_switch`** (упр. рег. 5036) |
| 4562–4564 | — | reg_4562_raw..4564_raw | [RAW] Резервные регистры (всегда 0) |

> **Примечание**: для чтения 4560/4561 нужно расширить опрос — например, добавить 4-й блок `{0x11D0, 2}` (4560–4561). Сейчас эти регистры не читаются, из-за чего `grid_connected_switch` в коде берётся из 4530 (недокументированный регистр).

---

## 5. Дополнительные параметры Batch Read (ответы dev_rpc_update, Big-Endian)

| Значение (BE) | Hex-кадр | Параметр на веб-портале Siseli | Примечание (передаётся в dev_rpc_update) |
|---------------|----------|-------------------------------|------------------------------------------|
| 5 | 00 05 | Low Battery cut-off Soc (%) | [OK] Порог отключения АКБ по SOC (5 %) |
| 33 | 00 21 | Power point of dual output function (%) | [OK] Порог мощности второго выхода (33 %) |
| 50 | 00 32 | Comeback utility mode Soc point (%) | [OK] Порог возврата на сеть по SOC в режиме SBU (50 %) |
| 55 / 95 | 00 37 / 00 5F | Dual output Soc point / Comeback battery Soc | [OK] Пороги SOC второго выхода (55 %) и возврата на АКБ (95 %) |
| 2 / 1 | 00 02 / 01 00 | GRID-tie current (A) / AC Delay Enable | [OK] Ток отдачи в сеть (2 A) и задержка подключения сети (1 = enable) |

---

## 6. Блоки zsui (4553) и yoMY (4565–4584)

| Блок | Регистры | Ключ в HA (SENSORS) | Описание |
|------|----------|---------------------|----------|
| zsui | 4553 (1 слово) | status_flags_4553_raw | [OK] Дубль Sgx0[1] (4553). В текущей реализации уже приходит в опросе #3 как `w[1]` — отдельный опрос не требуется |
| yoMY | 4565–4584 (20 слов) | reg_4565_raw..4584_raw | [OK] Регистры второго трекера PV2; на 1-MPPT модели (POW-HVM4.2K-24V-E) все 20 слов равны 0. В текущей реализации не опрашивается — для 1-MPPT допустимо |

---

## 7. Подтверждённые команды управления (Modbus FC06) и системные RPC-пакеты DTU

| Команда / Рег. | Hex / Код | Записываемые значения | Действие в приложении PowMr | Связанный регистр чтения / топик |
|----------------|-----------|----------------------|------------------------------|----------------------------------|
| 5004 (FC06) | 0x138C | 1 = On, 0 = Off | LCD backlight switch (подсветка ЖК-экрана) | Регистр 4535, бит 0x0004: 1=On, 0=Off |
| 5034 (FC06) | 0x13AA | 1 = On, 0 = Off | Grid connected switch (подмешивание/отдача в сеть) | Регистр 4560 (инверсный: 0=On, 1=Off) |
| 5036 (FC06) | 0x13AC | 1 = On, 0 = Off | LED pattern switch (RGB-подсветка корпуса) | Регистр 4561 (инверсный: 0=On, 1=Off) |
| 5037 (FC06) | 0x13AD | 1 = On, 0 = Off | Dual output switch (управление вторым выходом) | Регистр 4554 (битовая маска статусов) |
| 5050 (FC06) | 0x13BA | 0 = USE, 1 = PYLON | BMS communication protocol type (протокол BMS) | Настройка протокола связи с BMS |
| DTU RPC | c=5, i=512 | JSON {"c":5,"i":512,...} | Пакетный опрос настроек (Batch Read) | Вызывает внеочередной dev_prop_post и серию dev_rpc_update |

---

## Обозначения достоверности

- **[OK]** — подтверждено по коду, таблицам RWB1 и живым дневным/вечерним/RPC-пакетам, а также по логам на POW-HVM4.2K-24V-E.
- **[~]** — подтверждено по совпадению значений/команд, требует проверки в граничных режимах.
- **[RAW]** — в текущих дампах значение статично (0) либо регистр не документирован в PDF.

---

## Приложение. Ключевые расхождения между картой и текущим кодом

| # | Регистр в карте | Что сейчас в коде | Что должно быть |
|---|------------------|-------------------|-----------------|
| A1 | 4515 = дубль load_pct | pv2_v ← words[14] (4515) | убрать (или явно 0 на 1-MPPT) |
| A2 | 4516 = резерв/ток PV2 | pv2_power ← words[15] (4516) | убрать |
| A3 | 4520 = pv_access_flag | output_source_priority ← words[19] (4520) | pv_access_flag ← 4520; output_source_priority ← 4537 |
| A4 | — | pv2_current = P/V от 4515/4516 | убрать |
| A5 | 4517, 4518, 4520 | не публикуются | добавить dual_output_turn_off_voltage, main_cpu_version, pv_access_flag |
| B1 | 4536 = P16, 4537 = P01 | charger_source_priority ← 4537 (w[15]) через charger_priority_to_string_ | charger_source_priority ← 4536 (w[14]) через charger_priority_to_string_ (CSO/SNU/OSO); output_source_priority ← 4537 (w[15]) через новый output_source_priority_to_string_ (USB/SUB/SBU/MKS) |
| B2 | 4560 = grid_connected_switch (инверсный) | grid_connected_switch ← 4530 (бит 0x0100) | grid_connected_switch ← 4560 (инверсия: 0→1, 1→0) |
| B3 | 4529 не документирован | battery_pieces ← w[7] (4529) | оставить с пометкой [RAW] или убрать |
| B4 | 4526, 4528, 4535, 4536, 4538, 4540, 4542 | не публикуются | добавить (в т.ч. декод 9 флагов 4535, P16/P03/P09/P10) |
| C1 | 4553 бит 0x0100 = grid_active | binary_ac_active ← бит 0x0020 | переключить на 0x0100 |
| C2 | 4554 бит 0x0002 = PV active | не публикуется | добавить binary_pv_active |
| C3 | 4556 start_balancing_immediately | не публикуется | добавить |
| C4 | 4553 биты 0x0004, 0x0400, 0x1000 | не используются | добавить mppt_charge_active, mains_connected, pv_working |
| D1 | 4560 не опрашивается | — | добавить опрос-блок {0x11D0, 2} |
| D2 | 4561 не опрашивается | — | опционально (в том же блоке) |
| E1 | 4501 status_code | 1=Standby, 2=Line, 3=Battery, 4=Bypass, 5=Fault, 6=Charging | 1=Test, 2=Stand By, 3=Invert, 4=Line, 5=Bypass, 6=Fault, 7=ShutDown |
| E2 | 4536 P16 | case 3 → OSO | ✓ оставить как есть (подтверждено) |
| E3 | 4539 / 4555 | battery_type_to_string_, charger_status_to_string_ | ✓ оставить как есть |

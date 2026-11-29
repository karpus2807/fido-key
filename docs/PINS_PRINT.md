# Fidokey — Pin Map (print sheet)

**Board:** ESP32-S3 · **Firmware:** v0.7 · **Date:** 2026-11-05

Flash / serial → USB-UART · FIDO HID / OTP keyboard → USB OTG

---

## 1. Master GPIO summary

| GPIO | Device              | Signal                          |
|------|---------------------|---------------------------------|
| 1    | Touch (TTP223)      | SIG (user presence, active HIGH)|
| 4    | Battery ADC         | Fallback only (if no MAX)       |
| 5    | TP4056              | CHRG# (optional)                |
| 6    | TP4056              | STDBY# (optional)               |
| 8    | MAX17043            | SDA                             |
| 9    | MAX17043            | SCL                             |
| 11   | PN532 (future)      | I2C SDA / SPI SCK               |
| 13   | PN532 (future)      | I2C SCL / SPI MOSI              |
| 10   | PN532 SPI (future)  | MISO                            |
| 2    | PN532 SPI (future)  | SS                              |
| 21   | OLED + DS3231       | SDA                             |
| 47   | OLED + DS3231       | SCL                             |
| EN   | PN532 RST (opt.)    | Shared with ESP reset button    |

**I2C buses (do not mix):**

| Bus        | Pins     | Devices              |
|------------|----------|----------------------|
| OLED bus   | 21 / 47  | SSD1306 + DS3231     |
| Gauge bus  | 8 / 9    | MAX17043 only        |
| NFC bus    | 11 / 13  | PN532 (future)       |

---

## 2. Touch sensor

| Module pin | ESP32-S3 |
|------------|----------|
| VCC        | 3V3      |
| GND        | GND      |
| I/O (SIG)  | GPIO1    |

---

## 3. OLED SSD1306 (addr `0x3C`)

| Module pin | ESP32-S3 |
|------------|----------|
| VCC        | 3V3      |
| GND        | GND      |
| SDA        | GPIO21   |
| SCL / SCK  | GPIO47   |

---

## 4. DS3231 RTC (addr `0x68`)

| Module pin | ESP32-S3        |
|------------|-----------------|
| VCC        | 3V3             |
| GND        | GND             |
| SDA        | GPIO21 (w/ OLED)|
| SCL        | GPIO47 (w/ OLED)|
| SQW / 32K  | leave open      |

CR2032 recommended for offline TOTP time.

---

## 5. MAX17043 fuel gauge (addr `0x32` / `0x36`)

| Module pin     | Connection                    |
|----------------|-------------------------------|
| VCC            | 3V3                           |
| GND            | GND                           |
| SDA            | GPIO8                         |
| SCL            | GPIO9                         |
| JST+ / CELL / +| LiPo + (= TP4056 B+)          |
| JST− / −       | LiPo − + GND                  |
| QSt / QSTRT    | GND                           |
| ALT / ALRT     | leave open                    |

---

## 6. TP4056 + 3.3 V LDO (power path)

| From              | To                                      |
|-------------------|-----------------------------------------|
| Charge USB 5V     | TP4056 IN+                              |
| Charge GND        | TP4056 IN− + common GND                 |
| LiPo +            | TP4056 B+ **and** MAX CELL              |
| LiPo −            | TP4056 B− + GND                         |
| TP4056 OUT+       | LDO IN                                  |
| LDO OUT           | ESP 3V3, OLED VCC, DS3231 VCC, MAX VCC  |
| TP4056 CHRG       | GPIO5 (optional)                        |
| TP4056 STDBY      | GPIO6 (optional)                        |

**Rule:** LiPo / TP4056 OUT → **LDO → 3V3**. Never put raw LiPo on ESP 3V3 or board 5V.

---

## 7. PN532 NFC — future (firmware deferred)

Genuine PN532 required for FIDO-NFC (current HW-147C Si512 clone = unsuitable).

### I2C mode — DIP ON / OFF

| PN532     | ESP32-S3 |
|-----------|----------|
| VCC       | 3V3      |
| GND       | GND      |
| SDA       | GPIO11   |
| SCL       | GPIO13   |
| RST       | EN (opt) |
| IRQ       | open     |

### SPI mode — DIP OFF / ON

| PN532 | ESP32-S3 |
|-------|----------|
| SCK   | GPIO11   |
| MOSI  | GPIO13   |
| MISO  | GPIO10   |
| SS    | GPIO2    |
| VCC   | 3V3      |
| GND   | GND      |

After DIP change → power-cycle module.

---

## 8. USB ports

| Port     | Use                          |
|----------|------------------------------|
| USB-UART | Flash + serial monitor       |
| USB OTG  | FIDO2 HID + OTP USB keyboard |

---

## 9. Quick checklist (wiring day)

- [ ] Touch: VCC / GND / GPIO1  
- [ ] OLED: 3V3 / GND / SDA21 / SCL47  
- [ ] DS3231: same I2C as OLED + CR2032  
- [ ] MAX17043: SDA8 / SCL9 + CELL to LiPo+  
- [ ] TP4056 → LDO → 3V3 rail  
- [ ] NFC (later): genuine PN532 on 11/13  
- [ ] FIDO test cable on USB OTG  

---

*Fidokey lab — educational / personal use only. Not for production accounts.*

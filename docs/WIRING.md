# Fidokey wiring (defaults)

Use this map on the **current ESP32-S3 board (no camera)**.  
Flash/monitor: `/dev/ttyACM0` (COM). FIDO HID: native **USB** port.

## Defaults

| Function | Connection |
|----------|------------|
| Flash / serial | USB-UART port |
| FIDO HID | **USB OTG** port |
| FIDO user presence | **Touch sensor** (not BOOT) |
| Touch VCC | **3V3** |
| Touch GND | **GND** |
| Touch I/O (SIG) | **GPIO1** |
| SSD1306 OLED VCC | **3V3** |
| SSD1306 OLED GND | **GND** |
| SSD1306 OLED SDA | **GPIO21** |
| SSD1306 OLED SCL / **SCK** | **GPIO47** (module pe `SCK` = I2C clock) |
| MAX17043 SDA | **GPIO8** (alag I2C — OLED se share mat karo) |
| MAX17043 SCL | **GPIO9** |
| MAX17048 VCC | **3V3** |
| MAX17048 GND | **GND** |
| MAX17048 CELL / BAT+ sense | LiPo **BAT+** (TP4056 B+ ke saath) |
| TP4056 CHRG / STDBY | optional — agar module pe nahi to skip (GPIO5/6 free) |
| Battery ADC divider (fallback only) | **GPIO4** — MAX17048 ke baad zaroori nahi |

OLED I2C addr **`0x3C`**. MAX17048 addr **`0x36`**. DS3231 addr **`0x68`** (optional AT24C32 EEPROM **`0x57`**).

### DS3231 CMOS RTC (time keep for TOTP offline)

| DS3231 | ESP32-S3 |
|--------|----------|
| VCC | **3V3** |
| GND | **GND** |
| SDA | **GPIO21** (same bus as OLED) |
| SCL | **GPIO47** |
| SQW / 32K | leave open |

Fit a **CR2032** so time survives power loss. Firmware: Wi‑Fi/SNTP (or `time set`) → save UTC into CMOS; boot without Wi‑Fi → restore from CMOS.

### Battery system (complete) — TP4056 charge + MAX17043 gauge + LDO

**Do not** put LiPo (4.2 V) straight on ESP **3V3**. Always **TP4056 → 3.3 V LDO → ESP**.

**Roles**
| Module | Kaam |
|--------|------|
| **TP4056** | Charging (USB 5V → LiPo); battery power out |
| **MAX17043** | Battery % + mV (I2C `0x32`/`0x36`) — sense via module **JST / “+” pad** |
| **3.3 V LDO** | TP4056 OUT → clean 3V3 for ESP + OLED + DS3231 + MAX **VCC** |

#### Complete circuit (preferred)

```text
                    CHARGE USB 5V (TP4056 micro-USB / IN+)
                              │
                              ▼
                    ┌─────────────────────┐
                    │       TP4056        │
                    │  IN+           IN− ─┼─── GND (common)
                    │                     │
                    │  B+             B− ─┼─── GND
                    │   │                 │
                    │  OUT+          OUT−─┼─── GND
                    │   │                 │
                    │  CHRG / STDBY       │  (many modules: pins missing — skip OK)
                    └────┬────────────────┘
                         │
           ┌─────────────┼─────────────────────────────┐
           │             │                             │
           ▼             ▼                             ▼
      ┌────────┐   BATTERY NODE                   ┌─────────┐
      │ LiPo   │   (same net everywhere)          │ 3.3V    │
      │  +  −  │                                  │ LDO     │
      └──┬──┬──┘                                  │ IN  OUT ┼──► 3V3 RAIL
         │  │                                     │ GND─────┼──► GND
         │  └─────────────── GND                  └─────────┘
         │                                                   │
         │  MAX17043 battery sense MUST tap here             │
         │  (module JST+ or silk “+” / BAT+)                 │
         │                                                   │
         │         ┌──────────────────────┐                  │
         └────────►│ MAX17043 breakout    │◄── VCC ──────────┤
                   │  JST+ / “+”  = CELL  │                  │
                   │  JST− / “−”  = GND ──┼── GND            │
                   │  VCC  SDA  SCL       │                  │
                   │  QSt→GND  ALT=open   │                  │
                   └───────┬────┬─────────┘                  │
                           │    │                            │
              ESP GPIO21 ◄─┘    └─► ESP GPIO47               │
                                                             │
                   ┌─────────────────────────────────────────┤
                   │  3V3 RAIL feeds:                        │
                   │    ESP32-S3 3V3                          │
                   │    OLED VCC (SDA21/SCL47, addr 0x3C)     │
                   │    DS3231 VCC (same I2C, addr 0x68)      │
                   │    MAX17043 header VCC (I2C pull-ups)    │
                   └─────────────────────────────────────────┘

ESP flash/FIDO USB (COM / OTG) = data + optional board 5V for ESP when plugged.
Charging power path = TP4056 USB (keep separate for clean charge).
```

#### Connection table

| From | To |
|------|-----|
| Charge USB **5V** | TP4056 **IN+** |
| Charge USB **GND** | TP4056 **IN−** + common GND |
| LiPo **+** | TP4056 **B+** **and** MAX **JST+ / “+”** |
| LiPo **−** | TP4056 **B−** + GND + MAX **JST− / “−”** |
| TP4056 **OUT+** | LDO **IN** |
| LDO **OUT** | ESP **3V3**, OLED VCC, DS3231 VCC, MAX **VCC** |
| MAX **SDA** | **GPIO8** (dedicated bus) |
| MAX **SCL** | **GPIO9** |
| MAX **QSt** | **GND** |
| MAX **ALT** | open |
| TP4056 **CHRG/STDBY** | skip if module pe pins nahi (GPIO5/6 unused) |

#### ASCII — I2C + sense

```text
ESP32-S3              OLED           DS3231          MAX17043
--------              ----           ------          --------
3V3 ────────────────► VCC ─────────► VCC ─────────► VCC (header)
GND ────────────────► GND ─────────► GND ─────────► GND / JST−
GPIO21 ─────────────► SDA ─────────► SDA
GPIO47 ─────────────► SCL ─────────► SCL
GPIO8  ────────────────────────────────────────────► SDA  (own bus)
GPIO9  ────────────────────────────────────────────► SCL
                                                     QSt → GND
LiPo+ / TP4056 B+ ─────────────────────────────────► JST+ / “+”
TP4056 OUT+ → 3.3V LDO → 3V3 (above)
TP4056 IN+  ← charge USB 5V
```


#### MAX17043 module — typical 8 pins (tumhara board)

| Pin | Wire? | Notes |
|-----|-------|--------|
| **VCC** | ESP **3V3** | I2C pull-ups / logic |
| **GND** | ESP **GND** | common with battery − |
| **SDA** | **GPIO8** | dedicated (OLED 21 pe mat) |
| **SCL** | **GPIO9** | dedicated (OLED 47 pe mat) |
| **BAT+** / JST+ | LiPo **+** (same as TP4056 B+) | CELL sense |
| **BAT−** / JST− | LiPo **−** + GND | |
| **ALT** / ALRT | **khali** | optional interrupt |
| **QST** / QSTRT | prefer **GND** (ya onboard resistor) | Quick-Start |

Firmware uses Quick-Start before VCELL reads (needed for many `0x32` clones). OLED/DS3231 remain on **21/47**.

| Part | Notes |
|------|--------|
| TP4056 | Prefer **DW01 + OUT** pads; ~400–450 mA charge for 450 mAh pack |
| MAX17048 | Firmware auto-detects on boot; serial: `MAX17048 OK` |
| 3.3 V LDO | Required for stable OLED + WiFi |
| GPIO4 divider | Sirf tab jab MAX17048 na ho (fallback) |

**Brownout:** LiPo / TP4056 OUT ko board **`5V` pe mat lagao** — LDO → **`3V3`**.

### Touch sensor (3-pin)

Typical TTP223-style: **VCC / GND / I/O**.  
Firmware: **active HIGH** on GPIO1 (internal pull-down).  
Do **not** use on-board BOOT for FIDO UP.

### OLED UI + TOTP (active)

Boot animation, then a **status home** screen (refreshes ~1s):

- Top: **FIDOKEY** + USB / Wi‑Fi / BT / PIN / **battery** icons  
- Center: **battery %** + state (`chg`/`full`/`bat`) + voltage  
- Wi‑Fi AP/STA + IP, PIN/BT, time, OTP, CHG/FULL/BAT tag  

FIDO register/sign prompts pulse **TOUCH** until the sensor is pressed.

| Gesture | Action |
|---------|--------|
| Short touch | FIDO UP · in OTP mode: **next account** |
| ~0.6s press (OTP mode) | **Type 6-digit code + Enter** (USB keyboard) into focused login field |
| Hold ~1.2s | Enter / exit **TOTP** screen |

OTP auto-submit needs **USB OTG** plugged into the PC (same cable as FIDO). Click the website TOTP box first, then medium-press the touch.

### Web admin (Wi‑Fi SoftAP)

On boot the device opens a SoftAP (default name like `Fidokey-XXXX`, password **`CHANGE_ME_DEFAULT_PIN`**).

1. Phone/PC → join that AP (password **`CHANGE_ME_DEFAULT_PIN`**)  
2. Browser → **http://192.168.4.1**  
3. Login **`admin` / `CHANGE_ME_ADMIN_PASS`** (change under **Account** ASAP)  
4. Default FIDO clientPIN (lab): **`CHANGE_ME_DEFAULT_PIN`**

Web UI covers: Wi‑Fi STA scan/connect, SoftAP (always on), BLE, SNTP, FIDO PIN, TOTP/HOTP + **QR import** (camera/upload Google Authenticator export), admin password.

After setup, SoftAP **and** home Wi‑Fi both serve the same UI (no Wi‑Fi hopping):
- SoftAP: **http://192.168.4.1** (or **https://192.168.4.1** for camera QR — accept self-signed cert)
- STA: **http(s)://&lt;STA-IP&gt;** (OLED / Status page)
- mDNS: **http://fidokey.local** / **https://fidokey.local**
- Browser camera QR needs **HTTPS** (Firefox/Chrome). HTTP pe screenshot upload use karo.

After STA joins a network with internet, **SNTP** sets the clock for TOTP automatically.

**UART console** (USB-UART `/dev/ttyACM0`, 115200) still works as backup:

```text
time set <unix_seconds>          # needed for TOTP if no Wi‑Fi/NTP
totp add github JBSWY3DPEHPK3PXP
hotp add vpn JBSWY3DPEHPK3PXP 0  # optional start counter
totp list
hotp next 0                      # advance HOTP counter
totp code
```

OTP screen: short = next account · ~0.6s = type code+Enter (USB kbd) · hold = exit.  
Get unix time on PC: `date +%s`

### PN532 V3 — I2C final (GPIO11/13)

**DIP:** SW1 **ON**, SW2 **OFF** → USB unplug/plug.

| PN532 (4-pin) | ESP32-S3 |
|---------------|----------|
| **VCC** | **3V3** |
| **GND** | **GND** |
| **SDA** | **GPIO11** |
| **SCL** | **GPIO13** |
| **RST** (active-low) | **EN** (ESP RST button net) — button resets ESP + NFC together |
| IRQ | open (optional) |

Shared reset: PN532 **RST** → ESP32 **EN** (same pad the onboard RESET button pulls low).  
Firmware must **not** claim EN as a GPIO. Alt: RST → **GPIO12** and set `PN532_RST_GPIO 12` for a boot pulse only.

OLED + DS3231 stay on **GPIO21/47**. MAX17043 on **GPIO8/9**. Touch **GPIO1**.

```text
ESP32-S3          OLED/DS3231       MAX17043        PN532 I2C
--------          -----------       --------        ---------
3V3 ------------> VCC ------------> VCC ----------> VCC
GND ------------> GND ------------> GND ----------> GND
GPIO21 ---------> SDA
GPIO47 ---------> SCL
GPIO8  ----------------------------> SDA
GPIO9  ----------------------------> SCL
GPIO11 -------------------------------------------> SDA
GPIO13 -------------------------------------------> SCL
```

Addr may be **0x24** (genuine) or **0x28** (some clones) — firmware probes both.

### Avoid

- GPIO0 — BOOT/download  
- GPIO19/20 — native USB  
- GPIO35–37 — PSRAM  
- GPIO45 — strapping  
- GPIO48 — often WS2812  


### Manuals / how-to (HW-147C)

There is **no official “HW-147C v0.0.1” PDF**. Closest guide is Elechouse PN532 V3 (same DIP/pin layout clones copy):

- [Elechouse PN532 Manual V3](https://www.elechouse.com/elechouse/images/product/PN532_module_V3/PN532_%20Manual_V3.pdf)
- [Mirror](https://dangerousthings.com/wp-content/uploads/PN532_Manual_V3.pdf)
- [HandsOnTec copy](https://handsontec.com/dataspecs/PN532_Manual_V3-1.pdf)
- NXP chip datasheet: [PN532/C1](https://www.nxp.com/docs/en/nxp/data-sheets/PN532_C1.pdf)

**DIP (Channel1 / Channel2):**

| Mode | SW1 | SW2 |
|------|-----|-----|
| HSU (default) | OFF | OFF |
| I2C | ON | OFF |
| SPI | OFF | ON |

- I2C + HSU share the **same 4-pin pads**: front silk `SDA/SCL`, **back silk `TXD/RXD`**.
- HSU: module **TXD → ESP RX**, module **RXD → ESP TX**, baud **115200**.
- SPI: use SPI header `SCK/MISO/MOSI/SS` (+ optional IRQ/RSTO), not the 4-pin alone.
- VCC **3.3–5 V**. After DIP change → **power cycle**.

**Clone warning:** many HW-147C boards report I2C `0x28` / fail PN532 libs and may be **SI512 / MFRC522-class**, not real PN532 (`0x24`). Real PN532 GetFirmwareVersion returns IC=`0x32`.

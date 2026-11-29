# PROJECT PLAN: ESP32-S3 DIY SECURITY KEY (Fidokey)

Source: Ajay project brief, 2026-10-27. Full requirements retained for acceptance tracking.

## Objective

USB FIDO2/WebAuthn + NFC FIDO2 (PN532) + TOTP on OLED + button UP. Educational/personal use. No commercial certification claims. No ATECC608B required for initial prototype.

## Phases

1. Hardware inspect + candidate eval + USB FIDO2  
2. NFC transport  
3. TOTP + OLED UI  
4. Security review, recovery docs, final status report  

## Execution rules

- No flash until board + recovery confirmed  
- No guessed pin wiring  
- No fabricated test results  
- No irreversible Secure Boot / flash encryption without approval  
- Prefer existing open-source stacks; ESP-IDF preferred  

Living docs: `docs/`, `progress/`, `README.md`.

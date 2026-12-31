# iOS Cellular Runtime

User-space cellular injection and CoreTelephony entitlement runtime components for HackiOS.

- [cellular/](cellular/): `libdarwin-cellular.dylib` runtime bridge (`cellular_logic.h`, `inject_cellular.m`) injected into cellular services (`CommCenter`, `SpringBoard`) to expose virtual SIM, operator, registration, and data status.
- [phone/](phone/): `libdarwin-phone.dylib` (`inject_phone.m`, `phone_pdu.h`), injected into `imagent` and the programs that show or dial numbers: text messages and calls through the modem. Tested on a Mac only.

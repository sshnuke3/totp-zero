# TOTP Zero

Offline TOTP two-factor token for the M5Stack CardputerZero: live 6/8-digit
codes with a countdown bar on the 320×170 screen, driven entirely from the
46-key keyboard. Secrets never leave the device and are never stored in
plaintext.

Built from the official [CardputerZero Template](https://github.com/CardputerZero/Template)
(LVGL 9.5 + CMake, MVVM) at commit `2a06e5e8bb23`, scaffolded with
`czdev new totp-zero --display-name "TOTP Zero"`.

## Features (v0.1.0)

- PIN unlock (4–8 digits). First run creates the PIN; the vault is encrypted
  with a PIN-derived key: PBKDF2-HMAC-SHA256 (120k iterations, random salt)
  + ChaCha20-Poly1305 AEAD (RFC 8439), implemented in-tree so desktop and
  device builds need no external crypto library. Wrong PIN and tampering
  both fail the AEAD tag. Vault file mode 0600, atomic replace.
- Account list with grouped codes (`123 456`), countdown bar, seconds left;
  codes turn amber in the last 5 seconds.
- Enter: full-screen big code + next code. W/S or ↑/↓ switch accounts.
- A: add account — issuer, name, then a base32 secret or a full
  `otpauth://totp/...` URI (digits/period/algorithm honoured).
- D: delete with confirmation.
- Clock handling: warns when the system clock looks unset (before 2025);
  Left/Right adjust a manual offset of ±300 s, persisted in the vault.
- RFC 4226/6238 codes with SHA1/SHA256/SHA512, generated locally; no network
  needed once the clock is set.

Vault location: `$TOTP_ZERO_VAULT`, else
`$XDG_DATA_HOME/totp-zero/vault.tzv`, else `~/.local/share/totp-zero/vault.tzv`.

## Keys

| Page | Keys |
|---|---|
| PIN | `0-9` type, Enter OK, Esc quit |
| List | W/S or ↑/↓ move, Enter big code, A add, D delete, ←/→ clock offset, Esc quit |
| Big code | W/S switch, Esc/Enter back |
| Add | type, Enter next field / save, Tab next, Esc cancel |
| Delete | Y/Enter delete, N/Esc keep |

Fn+H help and Fn+J screenshot come from the template shell.

## Build

Desktop simulator (Linux):

```sh
cmake --preset linux-x86-64 -DTOTP_ZERO_BUILD_TESTS=ON
cmake --build --preset linux-x86-64-dbg
./build/linux-x86-64/Debug/totp-zero
ctest --test-dir build/linux-x86-64 -C Debug   # RFC + vault unit tests
```

Needs CMake ≥ 3.31, Ninja, SDL2, fmt, FreeType, libpng, libjpeg, zlib.
LVGL v9.5.0 is fetched at configure time.

Device package (aarch64 .deb):

```sh
cmake --workflow --preset cp0-cross-package
# -> dist/TOTP Zero_0.1.0_rev1_arm64.deb
```

The cross preset downloads the CM0 BSP sysroot on first configure.

## Status / verification

Verified 2026-12-31 in the build VM (no real device available):

- Unit tests pass (`totp_core_test`): RFC 4226 ×10, RFC 6238 ×18
  (SHA1/256/512), base32 tolerance, otpauth parsing, PBKDF2 vectors,
  RFC 8439 AEAD vector + tamper rejection, vault round-trip / wrong-PIN /
  no-plaintext-secret-in-file.
- Desktop simulator (Debug + Release) builds and was driven end-to-end
  under Xvfb with synthetic keystrokes: create PIN → add account by typed
  secret → add second account by otpauth URI → list → big code → Esc quit.
  `screenshot/main.png` and `screenshot/big-code.png` are real simulator
  captures (320×170) with demo accounts.
- Cross build + package succeed: `dist/TOTP Zero_0.1.0_rev1_arm64.deb`
  (about 1.0 MB; exact size/sha256 recorded with the release artifact),
  package `totp-zero`, arch `arm64`, no systemd service; the template's
  `validate_app_builder.cmake` passes with the package.
- **Not yet verified on a real CardputerZero**: the evdev keyboard map was
  extended from the template's nav-only map to the full keyboard
  (letters/digits/symbols/Shift/Caps) — that path, fbdev display, and
  on-device PIN-unlock latency (PBKDF2 120k) need a device.

Publishing to the CardputerZero Store still needs: a public source repo,
`czdev login` with the author's GitHub account, `czdev publish`, and — for
the first release — a short video of the app running on a real device in
the publish PR. Package name `totp-zero`, title `TOTP Zero` and share code
`TZ01` are first-come-first-served and unclaimed as of 2026-12-31.

## License

MIT. Template code © M5Stack Technology CO LTD; TOTP Zero code by sshnuke3.

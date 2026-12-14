# Halo More Weapon Slots

Native UE4SS mod for **Halo: Campaign Evolved** that expands the player inventory to four weapon slots.

## Features

The Microsoft Store and Steam builds can:

- retain weapons in all four internal inventory slots;
- automatically equip a newly collected third or fourth weapon through Halo's normal player-state transition;
- cycle through slots 1-4 without dropping the extra weapons;
- collect a skull with four occupied slots by performing an atomic pickup and restoring the equipped weapon without a visible drop animation;
- trade weapons with NPCs while all four slots are occupied, without leaving the player's weapon on the ground;
- keep large unequipped weapons in slots 3 and 4 correctly stowed, preventing Rocket Launcher and Fuel Rod Cannon models from entering the first-person view while crouched;
- support controller and keyboard interaction through the game's native input functions, including remapped controls.

## Known limitations

- Full-inventory skull pickup intentionally skips the normal skull pickup animation.
- The stock HUD only displays its original weapon indicators; this release does not add custom slot 3/4 HUD icons.

## Target runtime

- UE4SS v3.0.1-based custom build
- `Game__Shipping__Win64`
- Fast-path validated `HaloSimulation_tag_release.dll` profiles:
  - Microsoft Store: image size `0x2CE1000`, timestamp `0x6A641022`
  - Microsoft Store (August 18, 2026 update): image size `0x2CE1000`, timestamp `0x6A7A741D`
  - Microsoft Store update SHA-256: `37b81563f9b4501933a6f6318ac909fcac7d41f1867314b8b9455fa210ce2c83`
  - Steam: image size `0x2CE1000`, timestamp `0x6A6413B4`
  - Steam SHA-256: `82b8a3a006ba3f981d6857dc7f4e4e929ae5282587f31f92f77a3fa78f4b2dac`
  - Steam (August 18, 2026 update): image size `0x2CE1000`, timestamp `0x6A7A740A`
  - Steam update SHA-256: `c8c144404adf61a9de821c996682a7e66abadd7e530397d3bbde31c123203bf7`

All profiles use the same validated gameplay RVAs. A new timestamp is accepted automatically when every strong signature still matches at its expected RVA. Only functions that no longer match at their expected location are searched for elsewhere, and a scanned result is accepted only when the signature has exactly one executable match.

## Safety

The mod signature-validates every native function before installing hooks. A changed timestamp or image size alone no longer blocks the mod. If any hook signature is missing or ambiguous, the mod remains disabled and writes the reason to `MoreWeaponSlots_native.log`.

Do not call the reflected `UBlamUnitInventoryComponent.GetWeapon` function from the old Lua slot probe; that experiment caused a fatal crash. Custom HUD work remains disabled and isolated from the native inventory behavior.

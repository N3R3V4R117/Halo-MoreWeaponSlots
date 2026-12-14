# More Weapon Slots 1.6.1

## Main file

`MoreWeaponSlots-Steam-Microsoft-1.6.1.zip`

## Short description

Adds four weapon slots, preserves skull pickups and NPC weapon swaps, and prevents the problem holstered slot from clipping into first-person view. Compatible Steam and Microsoft builds use verified hooks; other game DLLs are accepted only when every required hook signature resolves uniquely.

Updated for the August 18, 2026 Steam and Microsoft Store game builds. Native fallback signatures were expanded from generic 16-byte prologues to unique 32-byte signatures so unchanged functions can be located safely after future binary layout changes.

Timestamp-only game updates now remain compatible automatically: the mod first validates every hook at its expected RVA and performs a broader scan only for a function that moved or changed.

## Installation

Extract the `MoreWeaponSlots` folder into your UE4SS `Mods` directory. Allow the new files to replace an older More Weapon Slots installation when updating.

## Safety

If a required native signature is missing or ambiguous, the mod disables its native hooks and records the reason in `MoreWeaponSlots_native.log` instead of guessing an address.

#!/usr/bin/env python3
"""Read Mijia BLE sensors over GATT and print JSON on stdout.

Invoked by lib/ble.js. Requires Python 3 with `bleak` installed:
    pip install bleak

Protocol note (verified on MJWSD05MMC, firmware F2.0-CFMK-LB-TMDZ v0026):
the advertisement carries only identity (frame control + product id + counter +
MAC, 11 bytes), so there is nothing to decrypt and no beacon key is involved.
The measurement is a plain GATT read of the private service characteristic:

    ebe0ccb1..  private service ebe0ccb0-7a0a-4b0c-8a1a-6ff2997da3a6
    characteristic ebe0ccc1-7a0a-4b0c-8a1a-6ff2997da3a6
        [0:2] temperature, int16 little-endian, 0.01 C
        [2]   humidity, uint8, percent
        [3:5] battery voltage, uint16 little-endian, millivolts

Usage:
    python ble.py AA:BB:CC:DD:EE:FF [more MACs...]
    python ble.py --scan 8            # list nearby BLE devices
"""
import asyncio
import json
import os
import sys

METER_DATA_UUID = "ebe0ccc1-7a0a-4b0c-8a1a-6ff2997da3a6"
METER_SERVICE_UUID = "ebe0ccb0-7a0a-4b0c-8a1a-6ff2997da3a6"
# The sensor broadcasts on a multi-minute duty cycle and sleeps in between, so
# a short window misses it often. Overridable for slow/crowded environments.
SCAN_SECONDS = float(os.environ.get("XIAOMI_BLE_SCAN_SECONDS", "25"))


def decode_meter(raw: bytes) -> dict:
    if len(raw) < 5:
        return {"error": f"unexpected frame: {raw.hex()}"}
    return {
        "temperatureC": round(int.from_bytes(raw[0:2], "little", signed=True) / 100.0, 2),
        "humidityPct": raw[2],
        "batteryMv": int.from_bytes(raw[3:5], "little"),
        "raw": raw.hex(),
    }


async def scan_devices(seconds: float) -> list:
    from bleak import BleakScanner
    found = await BleakScanner.discover(timeout=seconds, return_adv=True)
    rows = []
    for address, (device, adv) in found.items():
        service_data = adv.service_data or {}
        manufacturer = adv.manufacturer_data or {}
        rows.append({
            "address": address,
            "name": device.name or adv.local_name,
            "rssi": adv.rssi,
            "xiaomi": (0xFE95 in manufacturer) or any("fe95" in u.lower() for u in service_data),
        })
    rows.sort(key=lambda r: (not r["xiaomi"], r["rssi"] or -999), reverse=True)
    return rows


async def read_many(macs: list) -> list:
    """One scan, then connect to every requested sensor.

    Scanning per sensor would multiply the wait by the device count and miss
    broadcast windows; a single sweep covers all MACs, and the connects are
    cheap afterwards. Must scan before connecting: the WinRT backend resolves a
    bare MAC from the scan cache and otherwise reports device-not-found.
    """
    from bleak import BleakClient, BleakScanner

    found = await BleakScanner.discover(timeout=SCAN_SECONDS, return_adv=True)
    by_mac = {}
    for address, (device, _adv) in found.items():
        by_mac[address.upper()] = device

    results = []
    for mac in macs:
        device = by_mac.get(mac.upper())
        if device is None:
            results.append({"ok": False, "mac": mac,
                            "error": f"not found within {SCAN_SECONDS:.0f}s (device may be asleep)"})
            continue
        try:
            async with BleakClient(device, timeout=30.0) as client:
                raw = bytes(await client.read_gatt_char(METER_DATA_UUID))
            payload = decode_meter(raw)
            results.append({"ok": "error" not in payload, "mac": mac, **payload})
        except Exception as error:  # one failing sensor must not hide the others
            results.append({"ok": False, "mac": mac, "error": str(error)[:220]})
    return results


async def main(argv: list) -> int:
    try:
        import bleak  # noqa: F401
    except ImportError:
        print(json.dumps({"ok": False, "error": "python package 'bleak' is not installed"}))
        return 0

    if argv and argv[0] == "--scan":
        seconds = float(argv[1]) if len(argv) > 1 else 8.0
        rows = await scan_devices(seconds)
        print(json.dumps({"ok": True, "devices": rows}, ensure_ascii=False))
        return 0

    macs = [a for a in argv if ":" in a]
    if not macs:
        print(json.dumps({"ok": False, "error": "no MAC addresses given"}))
        return 0

    results = await read_many(macs)
    print(json.dumps({"ok": True, "sensors": results}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main(sys.argv[1:])))

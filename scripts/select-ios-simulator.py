#!/usr/bin/env python3
"""Print the UDID of an installed iPhone simulator at or above the deployment target.

Pins a current standard iPhone on the newest iOS runtime for l1e-mac. Override
with LAST1_SIMULATOR_NAME (comma-separated device-type names, first match wins).
Default: iPhone 16, iPhone 17, iPhone 16e.
"""

import json
import os
import subprocess
import sys

# Last1Wallet and Last1WalletHost both set IPHONEOS_DEPLOYMENT_TARGET = 18.0.
MINIMUM = (18, 0)
DEFAULT_PINNED = "iPhone 16,iPhone 17,iPhone 16e"


def simctl_json(*args):
    raw = subprocess.check_output(["xcrun", "simctl", *args], text=True)
    return json.loads(raw)


def version_key(value):
    parts = []
    for piece in str(value).replace("-", ".").split("."):
        if piece.isdigit():
            parts.append(int(piece))
    return tuple(parts)


def heavy(name):
    return any(word in name for word in ("Pro", "Max", "Plus", "Air"))


def pinned_names():
    raw = os.environ.get("LAST1_SIMULATOR_NAME", DEFAULT_PINNED)
    return [name.strip() for name in raw.split(",") if name.strip()]


def matches_pin(name, pinned):
    return name == pinned or name.startswith(pinned + " (")


def pin_rank(name):
    for index, pinned in enumerate(pinned_names()):
        if matches_pin(name, pinned):
            return (0, index)
    return (1, 99)


def newest_first(version):
    return tuple(-part for part in version)


def choose(devices):
    """Prefer a pinned iPhone on the newest iOS runtime at or above 18.0."""
    best = None
    for runtime, entries in devices.items():
        if "iOS" not in runtime:
            continue
        version = version_key(runtime)
        if version < MINIMUM:
            continue
        for device in entries:
            name = device.get("name", "")
            if not (device.get("isAvailable") and "iPhone" in name and device.get("udid")):
                continue
            pinned, pin_index = pin_rank(name)
            rank = (
                pinned,
                pin_index,
                newest_first(version),
                heavy(name),
                device.get("state") != "Booted",
                name,
            )
            if best is None or rank < best[0]:
                best = (rank, device, version)
    return best


def preferred_types(types):
    types = [
        device_type
        for device_type in types
        if "iPhone" in device_type.get("name", "") and device_type.get("identifier")
    ]
    types.sort(
        key=lambda device_type: (
            pin_rank(device_type.get("name", "")),
            heavy(device_type.get("name", "")),
            device_type.get("name", ""),
        )
    )
    return types


def main():
    chosen = choose(simctl_json("list", "devices", "available", "-j").get("devices", {}))
    if chosen:
        _, device, version = chosen
        print(
            "{} {}".format(device.get("name"), ".".join(str(part) for part in version)),
            file=sys.stderr,
        )
        print(device["udid"])
        return

    runtimes = [
        runtime
        for runtime in simctl_json("list", "runtimes", "available", "-j").get("runtimes", [])
        if runtime.get("isAvailable") and "iOS" in runtime.get("name", "") and runtime.get("identifier")
        and version_key(runtime.get("version") or runtime.get("identifier")) >= MINIMUM
    ]
    if not runtimes:
        sys.exit("no iOS simulator runtime at or above 18.0")
    runtimes.sort(
        key=lambda runtime: newest_first(version_key(runtime.get("version") or runtime.get("identifier")))
    )
    runtime = runtimes[0]
    types = preferred_types(simctl_json("list", "devicetypes", "-j").get("devicetypes", []))
    errors = []
    for device_type in types:
        try:
            created = subprocess.check_output(
                ["xcrun", "simctl", "create", "Last1 CI iPhone", device_type["identifier"], runtime["identifier"]],
                text=True,
                stderr=subprocess.PIPE,
            ).strip()
        except subprocess.CalledProcessError:
            errors.append(device_type.get("name", device_type["identifier"]))
            continue
        if created:
            print("created {} {}".format(device_type.get("name"), runtime.get("name", "")), file=sys.stderr)
            print(created)
            return
    sys.exit("could not create an iPhone simulator: " + ", ".join(errors))


if __name__ == "__main__":
    main()

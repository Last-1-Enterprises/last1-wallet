#!/usr/bin/env python3
"""Print the UDID of an installed iPhone simulator at or above the deployment target."""

import json
import subprocess
import sys

# Last1Wallet sets IPHONEOS_DEPLOYMENT_TARGET = 26.0.
MINIMUM = (26, 0)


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


def choose(devices):
    """Prefer the oldest runtime that can run the app, then a smaller iPhone."""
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
            rank = (version, heavy(name), device.get("state") != "Booted", name)
            if best is None or rank < best[0]:
                best = (rank, device, version)
    return best


def main():
    chosen = choose(simctl_json("list", "devices", "available", "-j").get("devices", {}))
    if chosen:
        _, device, version = chosen
        print("{} {}".format(device.get("name"), ".".join(str(part) for part in version)), file=sys.stderr)
        print(device["udid"])
        return

    runtimes = [
        runtime
        for runtime in simctl_json("list", "runtimes", "available", "-j").get("runtimes", [])
        if runtime.get("isAvailable") and "iOS" in runtime.get("name", "") and runtime.get("identifier")
        and version_key(runtime.get("version") or runtime.get("identifier")) >= MINIMUM
    ]
    if not runtimes:
        sys.exit("no iOS simulator runtime at or above 26.0")
    runtimes.sort(key=lambda runtime: version_key(runtime.get("version") or runtime.get("identifier")))
    runtime = runtimes[0]
    types = [
        device_type
        for device_type in simctl_json("list", "devicetypes", "-j").get("devicetypes", [])
        if "iPhone" in device_type.get("name", "") and device_type.get("identifier")
    ]
    types.sort(key=lambda device_type: (heavy(device_type.get("name", "")), device_type.get("name", "")))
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

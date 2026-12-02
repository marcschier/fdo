# Copyright (c) marcschier. Licensed under the MIT License.

"""Check historical EPID negotiation inputs, not signature or provider conformance."""

import hashlib
import re
import struct
import sys
import tarfile
from pathlib import Path


RELEASE_SHA256 = "5a45136fa1a59ef4da2e2db3f748e4c6ac9591cfd7cf629b2a6ae202a05c5210"
SNAPSHOT = "epid-verification-service-v1.1.9/cryptoMaterial.tgz"
GROUP = "cryptoMaterial/static/prod/epid11/000004DB/"
FIELDS = ("pubkey.crt.bin", "pubkey.crt", "sigrl.signed", "sigrl")
SDK_FIELDS = ("pubkey", "pubkey.crt.bin", "pubkey.crt", "sigrl", "sigrl.signed")
SIGNED_LIST = re.compile(r"cryptoMaterial/static/prod/epid11/([0-9A-F]{8})/sigrl[.]signed")


def check_archive(archive_path, output):
    with open(archive_path, "rb") as archive:
        digest = hashlib.sha256()
        for chunk in iter(lambda: archive.read(1024 * 1024), b""):
            digest.update(chunk)
        if digest.hexdigest() != RELEASE_SHA256:
            raise ValueError("The FDO verifier archive did not match its published SHA-256.")
        archive.seek(0)
        with tarfile.open(fileobj=archive, mode="r:gz") as release:
            with release.extractfile(SNAPSHOT) as snapshot:
                verify_material(snapshot, output)


def verify_material(snapshot, output):
    fields = {}
    required = set(FIELDS) | set(SDK_FIELDS)
    signed_lists = 0
    with tarfile.open(fileobj=snapshot, mode="r|gz") as material:
        for entry in material:
            list_match = SIGNED_LIST.fullmatch(entry.name)
            sample = entry.name.removeprefix(GROUP) if entry.name.startswith(GROUP) else None
            if list_match is None and sample not in required:
                continue
            if not entry.isfile() or not 1 <= entry.size <= 65535:
                raise ValueError(f"Unexpected historical archive entry: {entry.name}")
            with material.extractfile(entry) as source:
                data = source.read()
            if list_match is not None:
                verify_signed_list(data, int(list_match[1], 16))
                signed_lists += 1
            if sample in required:
                if sample in fields:
                    raise ValueError(f"Duplicate historical data: {entry.name}")
                fields[sample] = data

    if signed_lists != 11 or set(fields) != required:
        raise ValueError("The historical signed lists or required group inputs are missing.")
    sigma10, sigma11, signed, raw = (fields[name] for name in FIELDS)
    if sigma10[:4] != b"\x00\x01\x00\x0c" or sigma10[4:-64] != fields["pubkey"]:
        raise ValueError("The historical binary group certificate does not wrap its SDK public key.")
    if signed[4:-64] != raw:
        raise ValueError("The sample signed list does not wrap its raw list bytes.")

    cases = (
        ("EPID10 Appendix D", (sigma10,), 394,
         "e3ac5adb9e267e6c754b282eb05880c9168e9608e2a62037034e3665f7720f92"),
        ("EPID11 Appendix D", (sigma10, sigma11, signed), 1443,
         "077e0377a5377e526a23a85d8f17f56953eba4d6a40565a17cbc95d5b9e5bc0b"),
        ("Java PRI raw-list layout", (sigma10, sigma11, raw), 1375,
         "0f37838ebca7d02866069709e7e52c15c6bce4f1a07e875b571cd54054ceefc1"),
    )
    for label, inputs, length, digest in cases:
        encoded = b"".join(struct.pack(">H", len(data)) + data for data in inputs)
        if len(encoded) != length or hashlib.sha256(encoded).hexdigest() != digest:
            raise ValueError(f"The historical {label} negotiation bytes changed.")
        print(f"Verified {label} eB: {length} bytes.")
    print(f"Verified {signed_lists} historical signed-list structures, not current revocation status.")
    output.mkdir()
    for name in SDK_FIELDS:
        (output / name).write_bytes(fields[name])


def verify_signed_list(data, group):
    if len(data) < 16:
        raise ValueError("The signed list has no complete header.")
    version, blob_id, group_id, _, count = struct.unpack_from(">HHIII", data)
    if (version, blob_id, group_id) != (1, 14, group) or count == 0 or len(data) != 16 + 128 * count + 64:
        raise ValueError(f"Unexpected Appendix D signed-list structure for group {group:08X}.")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("Usage: Test-EpidNegotiationArchive.py <verifier release tar.gz> <new SDK fixture directory>")
    check_archive(sys.argv[1], Path(sys.argv[2]))

#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
Zero-SDK APK v2 (OpenWrt 25.12+) and IPK (OpenWrt 22.03-24.10) packager for leigod-oss-core.
Installs the static binary to /usr/bin/leigod-oss-core (0755).
"""

import argparse
import gzip
import hashlib
import io
import os
import subprocess
import tarfile
import time


def add_bytes_to_tar(tf: tarfile.TarFile, arcname: str, data: bytes, mode: int = 0o755, mtime: int = 0, with_apk_sha1: bool = False):
    ti = tarfile.TarInfo(name=arcname)
    ti.size = len(data)
    ti.mode = mode
    ti.uid = 0
    ti.gid = 0
    ti.uname = "root"
    ti.gname = "root"
    ti.mtime = mtime
    if with_apk_sha1:
        ti.pax_headers = {"APK-TOOLS.checksum.SHA1": hashlib.sha1(data).hexdigest()}
    tf.addfile(ti, io.BytesIO(data))


def add_dir_to_tar(tf: tarfile.TarFile, arcname: str, mtime: int = 0):
    ti = tarfile.TarInfo(name=arcname)
    ti.type = tarfile.DIRTYPE
    ti.mode = 0o755
    ti.uid = 0
    ti.gid = 0
    ti.uname = "root"
    ti.gname = "root"
    ti.mtime = mtime
    tf.addfile(ti)


def make_data_gz(binary_bytes: bytes, mtime: int, with_apk_sha1: bool) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0, compresslevel=9) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT if with_apk_sha1 else tarfile.USTAR_FORMAT) as tf:
            add_dir_to_tar(tf, "usr", mtime=mtime)
            add_dir_to_tar(tf, "usr/bin", mtime=mtime)
            add_bytes_to_tar(tf, "usr/bin/leigod-oss-core", binary_bytes, mode=0o755, mtime=mtime, with_apk_sha1=with_apk_sha1)
    return buf.getvalue()


def make_apk_control_gz(pkg_name: str, version: str, arch: str, data_size: int, data_sha256: str, mtime: int) -> bytes:
    pkginfo = (
        f"pkgname = {pkg_name}\n"
        f"pkgver = {version}-r0\n"
        f"pkgdesc = Standalone open-source TPROXY core and 5438 protocol bridge for Leigod Accelerator ({arch})\n"
        f"url = https://github.com/leigod-oss/leigod-oss-core\n"
        f"builddate = {mtime}\n"
        f"size = {data_size}\n"
        f"arch = {arch}\n"
        f"origin = {pkg_name}\n"
        f"license = Apache-2.0\n"
        f"datahash = {data_sha256}\n"
    ).encode("utf-8")

    raw_buf = io.BytesIO()
    with tarfile.open(fileobj=raw_buf, mode="w") as tf:
        add_bytes_to_tar(tf, ".PKGINFO", pkginfo, mode=0o644, mtime=mtime)
    raw = raw_buf.getvalue()
    end = len(raw)
    while end >= 512 and raw[end - 512 : end] == b"\x00" * 512:
        end -= 512
    gz_buf = io.BytesIO()
    with gzip.GzipFile(fileobj=gz_buf, mode="wb", mtime=0, compresslevel=9) as gz:
        gz.write(raw[:end])
    return gz_buf.getvalue()


def make_apk_signature_gz(control_gz: bytes, sign_key: str, mtime: int) -> bytes:
    pub_name = os.path.basename(sign_key) + ".pub"
    proc = subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", sign_key],
        input=control_gz,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )
    sig_bytes = proc.stdout
    raw_buf = io.BytesIO()
    with tarfile.open(fileobj=raw_buf, mode="w") as tf:
        add_bytes_to_tar(tf, f".SIGN.RSA256.{pub_name}", sig_bytes, mode=0o644, mtime=mtime)
    raw = raw_buf.getvalue()
    end = len(raw)
    while end >= 512 and raw[end - 512 : end] == b"\x00" * 512:
        end -= 512
    gz_buf = io.BytesIO()
    with gzip.GzipFile(fileobj=gz_buf, mode="wb", mtime=0, compresslevel=9) as gz:
        gz.write(raw[:end])
    return gz_buf.getvalue()


def build_mtime() -> int:
    """Allow reproducible builds via SOURCE_DATE_EPOCH."""
    return int(os.environ.get("SOURCE_DATE_EPOCH", time.time()))


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def build_apk(binary_path: str, version: str, arch: str, out_dir: str, sign_key: str = "") -> str:
    mtime = build_mtime()
    with open(binary_path, "rb") as fh:
        bin_bytes = fh.read()

    data_gz = make_data_gz(bin_bytes, mtime, with_apk_sha1=True)
    data_sha256 = hashlib.sha256(data_gz).hexdigest()
    control_gz = make_apk_control_gz("leigod-oss-core", version, arch, len(bin_bytes), data_sha256, mtime)

    parts = []
    if sign_key and os.path.isfile(sign_key):
        parts.append(make_apk_signature_gz(control_gz, sign_key, mtime))
    parts.append(control_gz)
    parts.append(data_gz)

    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, f"leigod-oss-core_{version}_{arch}.apk")
    with open(out_path, "wb") as fh:
        for p in parts:
            fh.write(p)
    return out_path


def build_ipk(binary_path: str, version: str, arch: str, out_dir: str) -> str:
    mtime = build_mtime()
    with open(binary_path, "rb") as fh:
        bin_bytes = fh.read()

    data_gz = make_data_gz(bin_bytes, mtime, with_apk_sha1=False)
    control_txt = (
        f"Package: leigod-oss-core\n"
        f"Version: {version}-1\n"
        f"Architecture: {arch}\n"
        f"Maintainer: leigod-oss\n"
        f"License: Apache-2.0\n"
        f"Section: net\n"
        f"Installed-Size: {len(bin_bytes)}\n"
        f"Description: Standalone open-source TPROXY core and 5438 protocol bridge for Leigod Accelerator ({arch})\n"
    ).encode("utf-8")

    ctrl_buf = io.BytesIO()
    with gzip.GzipFile(fileobj=ctrl_buf, mode="wb", mtime=0, compresslevel=9) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            add_bytes_to_tar(tf, "./control", control_txt, mode=0o644, mtime=mtime)
    ctrl_gz = ctrl_buf.getvalue()

    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, f"leigod-oss-core_{version}-1_{arch}.ipk")
    with gzip.GzipFile(filename=out_path, mode="wb", mtime=0, compresslevel=9) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            add_bytes_to_tar(tf, "./debian-binary", b"2.0\n", mode=0o644, mtime=mtime)
            add_bytes_to_tar(tf, "./control.tar.gz", ctrl_gz, mode=0o644, mtime=mtime)
            add_bytes_to_tar(tf, "./data.tar.gz", data_gz, mode=0o644, mtime=mtime)
    return out_path


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", required=True)
    ap.add_argument("--version", default="2.5.5")
    ap.add_argument("--arch", default="aarch64_generic")
    ap.add_argument("--format", choices=["apk", "ipk", "both"], default="both")
    ap.add_argument("--out", default="dist")
    ap.add_argument("--sign-key", default="")
    args = ap.parse_args()

    ver = args.version.lstrip("v")
    if args.format in ("apk", "both"):
        p = build_apk(args.binary, ver, args.arch, args.out, args.sign_key)
        print(f"[OK] Built APK: {p} ({os.path.getsize(p)} bytes)")
        print(f"     SHA256: {sha256_file(p)}")
    if args.format in ("ipk", "both"):
        p = build_ipk(args.binary, ver, args.arch, args.out)
        print(f"[OK] Built IPK: {p} ({os.path.getsize(p)} bytes)")
        print(f"     SHA256: {sha256_file(p)}")


if __name__ == "__main__":
    main()

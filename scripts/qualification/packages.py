"""Check locally built GFW packages and their bundled system plugins before signing."""

import hashlib
from pathlib import Path
import re
import subprocess
import sys
import tempfile


PLUGINS = ("vpp", "dpdk", "nginx", "haproxy", "prometheus", "ndpi", "frr", "nut",
           "qemu-guest-agent", "open-vm-tools")


def metadata(path):
    if path.suffix == ".deb":
        return tuple(subprocess.check_output(
            ["dpkg-deb", "-f", path, field], text=True).strip()
            for field in ("Package", "Version", "Architecture"))
    return tuple(subprocess.check_output(
        ["rpm", "-qp", "--qf", "%{NAME} %{VERSION}-%{RELEASE} %{ARCH}", path],
        text=True).split())


def plugins_for(version):
    dev = re.fullmatch(r"0\.22\.7-dev\.(\d+)(?:\.\d+)*", version)
    if version == "0.22.7" or dev and int(dev[1]) < 117:
        return PLUGINS
    return PLUGINS + ("sd-wan",)


def unpack(core, target, plugins):
    if core.suffix == ".deb":
        subprocess.run(["dpkg-deb", "-x", core, target], check=True)
    else:
        with subprocess.Popen(["rpm2cpio", core], stdout=subprocess.PIPE) as archive:
            subprocess.run(["cpio", "-idm", "--quiet", "./usr/sbin/gfw-agent",
                            *("./usr/share/gfw/plugins/gfw-" + name + ".rpm" for name in plugins)],
                           stdin=archive.stdout, cwd=target, check=True)
            if archive.wait():
                raise ValueError(f"{core}: rpm2cpio failed")


def verify(root):
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-(?:dev|rc)\.[0-9.]+)?", root.name):
        raise ValueError("expected dist/vVERSION")
    version = root.name[1:]
    plugins = plugins_for(version)
    expected = set()
    for distro in ("ubuntu26.04", "altp10", "altp11"):
        deb = distro.startswith("ubuntu")
        for arch in (("amd64", "arm64") if deb else ("x86_64", "aarch64")):
            suffix = (f"_{version}-1.{distro}_{arch}.deb" if deb
                      else f"-{version}-1.{distro}.{arch}.rpm")
            release = version.replace("-", "~") + "-1." + distro

            def check(package, name):
                if not package.is_file() or package.is_symlink():
                    raise ValueError(f"missing or unsafe package {package}")
                actual = metadata(package)
                if actual != (name, release, arch):
                    raise ValueError(f"{package}: unexpected metadata {actual}")

            for name in ("gfw", "gfw-nginx", "gfw-haproxy"):
                package = root / (name + suffix)
                check(package, name)
                expected.add(package)
            core = root / ("gfw" + suffix)
            with tempfile.TemporaryDirectory() as temp:
                unpack(core, temp, plugins)
                usr = Path(temp) / "usr"
                agent = (usr / "sbin/gfw-agent").read_bytes()
                for plugin in plugins:
                    name = "gfw-" + plugin
                    embedded = usr / "share/gfw/plugins" / (name + core.suffix)
                    check(embedded, name)
                    raw = embedded.read_bytes()
                    if hashlib.sha256(raw).hexdigest().encode() not in agent:
                        raise ValueError(f"{core}: mismatched hash for {name}")
                    if plugin in ("nginx", "haproxy") and (root / (name + suffix)).read_bytes() != raw:
                        raise ValueError(f"{core}: standalone and bundled {name} differ")
            print(core.name, "OK")
    extra = {p for p in root.iterdir() if p.suffix in (".deb", ".rpm")} - expected
    if extra:
        raise ValueError(f"unexpected packages {extra}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python3 scripts/qualification/packages.py dist/vVERSION")
    verify(Path(sys.argv[1]).resolve())

"""Create independently usable source and runtime archives from the reviewed inventory."""
from hashlib import sha256
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo
from build import build
from privacy_check import check, check_git_inventory
from release_files import ROOT

VERSION = "2.1.0-rc.3"


def package():
    build(ROOT / "dist")
    files = check()
    check_git_inventory()
    output = ROOT / "release"
    output.mkdir(exist_ok=True)
    sums = []
    for kind in ("linux", "source"):
        path = output / f"HomeRadar-{VERSION}-{kind}.zip"
        with ZipFile(path, "w") as archive:
            for item in sorted(files):
                name = item.relative_to(ROOT).as_posix()
                if kind == "linux" and (name.startswith((".", "web/", "tests/"))
                                       or (name.startswith("tools/") and name not in
                                           {"tools/mock_server.py", "tools/homenode_pushplus.py"})):
                    continue
                info = ZipInfo(name)
                info.create_system = 3
                info.external_attr = 0o100644 << 16
                archive.writestr(info, item.read_bytes(), compress_type=ZIP_DEFLATED)
        sums.append(f"{sha256(path.read_bytes()).hexdigest()}  {path.name}\n")
        print("Created", path.name)
    (output / "SHA256SUMS").write_bytes("".join(sums).encode("ascii"))


if __name__ == "__main__":
    package()

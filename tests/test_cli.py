"""Tests for the unified ``sam-fwx`` command (synthetic data, no firmware needed)."""
import io
import json
import os
import struct
import sys
import tarfile

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

import sam_fwx  # noqa: E402
from sam_fwx.cli import main  # noqa: E402
from sam_fwx.fw import lz4  # noqa: E402
from sam_fwx.fw.xxh import xxh32  # noqa: E402
from test_extract import build_image  # noqa: E402


def lz4_frame(payload: bytes) -> bytes:
    """An LZ4 frame holding ``payload`` in stored blocks, with a content checksum."""
    desc = bytes([0x64, 0x70])  # version 1, content checksum, 4 MiB max block
    out = struct.pack("<I", lz4.FRAME_MAGIC) + desc + bytes([(xxh32(desc) >> 8) & 0xFF])
    for i in range(0, len(payload), 4 << 20):
        block = payload[i:i + (4 << 20)]
        out += struct.pack("<I", len(block) | 0x80000000) + block
    return out + struct.pack("<I", 0) + struct.pack("<I", xxh32(payload))


@pytest.fixture
def image_path(tmp_path):
    p = tmp_path / "sboot.bin"
    p.write_bytes(build_image())
    return str(p)


def test_no_arguments_prints_a_guide_and_succeeds(capsys):
    assert main([]) == 0
    out = capsys.readouterr().out
    assert "sam-fwx" in out
    for command in ("split", "scan", "extract", "verify", "ls", "show", "cache"):
        assert command in out
    assert "Examples" in out


def test_version(capsys):
    with pytest.raises(SystemExit) as e:
        main(["--version"])
    assert e.value.code == 0
    assert capsys.readouterr().out.strip() == "sam-fwx " + sam_fwx.__version__


def test_split_list_writes_nothing(image_path, tmp_path, capsys):
    before = set(os.listdir(tmp_path))
    assert main(["split", image_path, "--list"]) == 0
    out = capsys.readouterr().out
    assert "bootloader" in out and "el3_mon" in out
    assert set(os.listdir(tmp_path)) == before


def test_split_extracts_to_outdir(image_path, tmp_path, capsys):
    out = tmp_path / "out"
    assert main(["split", image_path, "-o", str(out)]) == 0
    assert (out / "layout.json").exists()
    assert (out / "bootloader.bin").exists()
    assert "written to" in capsys.readouterr().out


def test_split_json_is_one_document(image_path, capsys):
    assert main(["split", image_path, "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert [i["name"] for i in doc["images"]][:2] == ["epbl", "bl2"]


def test_split_reads_lz4_input_directly(tmp_path, capsys):
    p = tmp_path / "sboot.bin.lz4"
    p.write_bytes(lz4_frame(build_image()))
    out = tmp_path / "out"
    assert main(["split", str(p), "-o", str(out)]) == 0
    assert (out / "bootloader.bin").exists()
    # outputs are named after the image, not after the compressed file
    assert (out / "sboot_signature.bin").exists()


def test_split_lz4_matches_plain_input(image_path, tmp_path, capsys):
    p = tmp_path / "lz" / "sboot.bin.lz4"
    p.parent.mkdir()
    p.write_bytes(lz4_frame(build_image()))
    assert main(["split", image_path, "--json"]) == 0
    plain = json.loads(capsys.readouterr().out)
    assert main(["split", str(p), "--json"]) == 0
    packed = json.loads(capsys.readouterr().out)
    plain.pop("input"), packed.pop("input")
    assert packed == plain


def _bl_tar(path, members):
    with tarfile.open(path, "w", format=tarfile.USTAR_FORMAT) as t:
        for name, data in members:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))


def test_split_whole_bl_package(tmp_path, capsys):
    pkg = tmp_path / "BL_TESTBUILD.tar.md5"
    _bl_tar(pkg, [("sboot.bin.lz4", lz4_frame(build_image())),
                  ("ssp.img", os.urandom(0x2000))])
    out = tmp_path / "out"
    assert main(["split", str(pkg), "-o", str(out)]) == 0
    assert (out / "sboot" / "layout.json").exists()
    assert (out / "sboot" / "bootloader.bin").exists()
    text = capsys.readouterr().out
    assert "sboot.bin" in text
    # a member with no secure-boot footer is reported, not fatal
    assert "ssp.img" in text and "skipped" in text


def test_split_bl_package_json(tmp_path, capsys):
    pkg = tmp_path / "BL_TESTBUILD.tar"
    _bl_tar(pkg, [("sboot.bin", build_image())])
    assert main(["split", str(pkg), "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["package"].endswith("BL_TESTBUILD.tar")
    assert doc["members"]["sboot.bin"]["images"][0]["name"] == "epbl"


def test_split_missing_file_is_a_clean_error(tmp_path, capsys):
    assert main(["split", str(tmp_path / "nope.bin")]) == 2
    err = capsys.readouterr().err
    assert err.startswith("error:") and "nope.bin" in err
    assert "Traceback" not in err


def test_split_corrupt_lz4_is_a_clean_error(tmp_path, capsys):
    p = tmp_path / "sboot.bin.lz4"
    p.write_bytes(lz4_frame(build_image())[:-4] + b"\x00\x00\x00\x01")  # wrong content checksum
    assert main(["split", str(p), "--list"]) == 2
    err = capsys.readouterr().err
    assert err.startswith("error:") and "Traceback" not in err


def test_split_rejects_a_file_with_no_footers(tmp_path, capsys):
    p = tmp_path / "random.bin"
    p.write_bytes(os.urandom(0x3000))
    assert main(["split", str(p), "--list"]) == 2
    assert capsys.readouterr().err.startswith("error:")


def test_scan_runs_through_the_same_command(tmp_path, capsys):
    assert main(["scan", str(tmp_path)]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["packages"] == []


def test_cache_needs_a_directory_and_names_the_variable(monkeypatch, capsys):
    monkeypatch.delenv("SAM_FWX_CACHE", raising=False)
    assert main(["cache", "stats"]) == 2
    assert "SAM_FWX_CACHE" in json.loads(capsys.readouterr().out)["error"]


def test_unknown_command_exits_with_usage_error(capsys):
    with pytest.raises(SystemExit) as e:
        main(["frobnicate"])
    assert e.value.code == 2

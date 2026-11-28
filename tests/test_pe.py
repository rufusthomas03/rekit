import pytest

from builders import IMAGE_BASE, build_pe
from rekit.pe import PE, PEError, rename_import


@pytest.fixture
def pe_bytes():
    return build_pe(b"hello world\0" + bytes(range(64)),
                    {"KERNEL32.dll": ["GetSystemTimePreciseAsFileTime", "Sleep"], "USER32.dll": ["MessageBoxW"]})


def test_parse_headers(pe_bytes):
    pe = PE.parse(pe_bytes)
    assert pe.is64 and pe.machine == 0x8664 and pe.image_base == IMAGE_BASE
    assert [s.name for s in pe.sections] == [".text", ".rdata", ".idata"]
    assert pe.sections[0].flags == "R-X"
    assert not pe.is_dll and not pe.is_dotnet


def test_imports(pe_bytes):
    imps = [(i.dll, i.name) for i in PE.parse(pe_bytes).imports()]
    assert imps == [("KERNEL32.dll", "GetSystemTimePreciseAsFileTime"), ("KERNEL32.dll", "Sleep"),
                    ("USER32.dll", "MessageBoxW")]
    assert PE.parse(pe_bytes).import_dlls() == ["KERNEL32.dll", "USER32.dll"]


def test_read_va_and_offsets(pe_bytes):
    pe = PE.parse(pe_bytes)
    assert pe.read_va(IMAGE_BASE + 0x2000, 11) == b"hello world"
    off = pe.va_to_offset(IMAGE_BASE + 0x2006)
    assert pe.offset_to_va(off) == IMAGE_BASE + 0x2006
    with pytest.raises(PEError):
        pe.read_va(IMAGE_BASE + 0x2000, 0x10000)      # runs past the section's raw data
    with pytest.raises(PEError):
        pe.rva_to_offset(0x900000)


def test_rename_import(pe_bytes):
    patched, hits = rename_import(pe_bytes, "GetSystemTimePreciseAsFileTime", "GetSystemTimeAsFileTime")
    assert len(hits) == 1 and len(patched) == len(pe_bytes)
    names = [i.name for i in PE.parse(patched).imports()]
    assert "GetSystemTimeAsFileTime" in names and "GetSystemTimePreciseAsFileTime" not in names
    assert rename_import(pe_bytes, "NotThere", "X")[1] == []
    with pytest.raises(PEError):
        rename_import(pe_bytes, "Sleep", "MuchLongerName")


def test_report_mentions_key_facts(pe_bytes):
    text = PE.parse(pe_bytes).report()
    assert "x64" in text and "PE32+" in text and "KERNEL32.dll" in text and "native code" in text


@pytest.mark.parametrize("junk", [b"", b"MZ", b"ZM" + bytes(200), b"MZ" + bytes(0x3A) + b"\x40\0\0\0" + bytes(64)])
def test_rejects_non_pe(junk):
    with pytest.raises(PEError):
        PE.parse(junk)

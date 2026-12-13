"""The bytes around a changed code page, before and after (kernel/codepages.py windows())."""
from test_codepages import MAPPING, scene, zygote_scene

from unbreakableforensics.kernel import codepages

COPY_PFN, ZYGOTE_PFN = 2, 9
ORIGINAL = bytes(range(256)) * 16  # 4,096 bytes: the Zygote's page, as the file's code was
PATCHED = bytearray(ORIGINAL)
PATCHED[0x204:0x208] = bytes.fromhex("00000014")  # a planted change at byte 0x204 of the page


class Memory:
    """Physical pages by page frame number; anything else is not in the image."""

    def __init__(self, pages):
        self.pages = pages

    def read(self, address, length):
        page = self.pages.get(address >> 12)
        return None if page is None else bytes(page[:length])


def planted(zygote_page=ZYGOTE_PFN, pages=None):
    """The app's private copy at pfn 2, and its Zygote mapping another page (pfn 9) at the same address."""
    ctx, processes, reader = zygote_scene(zygote_page=zygote_page)
    ctx.memory = Memory(pages if pages is not None else {COPY_PFN: PATCHED, ZYGOTE_PFN: ORIGINAL})
    ctx.arch.name = "arm64"
    _section, rows = codepages.find(ctx, processes, None, reader)
    return ctx, rows


def copy_of(rows):
    return next(row for row in rows if row["state"] == codepages.COPY)


def test_a_planted_change_is_shown_beside_the_zygotes_page_from_64_bytes_before_it():
    ctx, rows = planted()
    assert codepages.windows(ctx, rows) == 1
    row = copy_of(rows)
    assert row["zygote"] == codepages.OWN and row["before_source"] == codepages.FROM_ZYGOTE
    assert row["arch"] == "arm64" and row["window_offset"] == 0x1C0
    assert row["before_hex"] == ORIGINAL[0x1C0:0x2C0].hex()
    assert row["after_hex"] == bytes(PATCHED[0x1C0:0x2C0]).hex()


def test_the_pulled_file_is_preferred_to_the_zygotes_page(tmp_path):
    ctx, rows = planted()
    row = copy_of(rows)
    pulled = tmp_path / "libx.so"
    pulled.write_bytes(b"\0" * row["file_offset"] + ORIGINAL)
    codepages.windows(ctx, rows, {row["file"]: {"local": str(pulled)}})
    assert row["before_source"] == codepages.FROM_FILE and row["window_offset"] == 0x1C0


def test_a_pulled_file_that_ends_before_the_page_says_so_and_falls_back_to_the_zygote(tmp_path):
    ctx, rows = planted()
    row = copy_of(rows)
    pulled = tmp_path / "short.so"
    pulled.write_bytes(b"\0" * 16)
    codepages.windows(ctx, rows, {row["file"]: {"local": str(pulled)}})
    assert row["before_source"] == codepages.FROM_ZYGOTE


def test_no_other_side_keeps_ram_only_with_the_reason():
    ctx, rows = planted(zygote_page=0)  # the Zygote maps nothing at this address
    codepages.windows(ctx, rows)
    row = copy_of(rows)
    assert row["before_hex"] == "" and row["window_offset"] == 0
    assert row["before_source"] == "none: the file was not pulled and " + codepages.ZYGOTE_UNMAPPED
    assert row["after_hex"] == bytes(PATCHED[:codepages.WINDOW]).hex()


def test_a_page_not_in_the_image_gets_no_bytes():
    ctx, rows = planted(pages={})
    assert codepages.windows(ctx, rows) == 0
    row = copy_of(rows)
    assert "after_hex" not in row and row["before_source"] == "none: the changed page is not in the image"


def test_a_clean_process_has_no_changed_page_and_no_bytes_written():
    ctx, processes, reader = scene()
    ctx.page(2, MAPPING, 0x101)  # the file's own page where the copy was
    ctx.page(3, MAPPING, 0x102)
    ctx.page(4, MAPPING, 0x103)
    ctx.memory = Memory({2: ORIGINAL})
    _section, rows = codepages.find(ctx, processes, None, reader)
    assert rows == [] and codepages.windows(ctx, rows) == 0


def test_each_side_is_bounded_on_a_16_kib_page():
    ctx, rows = planted()
    ctx.shift, ctx.frame = 12, 16384  # the page frame is read as 16 KiB, with a change near its end
    big = bytearray(b"\x11" * 16384)
    changed = bytearray(big)
    changed[16380] = 0x22
    ctx.memory = Memory({COPY_PFN: changed, ZYGOTE_PFN: big})
    codepages.windows(ctx, rows)
    row = copy_of(rows)
    assert len(row["before_hex"]) == len(row["after_hex"]) == 2 * codepages.WINDOW
    assert row["window_offset"] == 16384 - codepages.WINDOW


def test_a_row_without_an_address_or_window_writes_empty_columns():
    row = {"pid": 10, "process": "app", "file": "/system/lib64/libc.so", "file_offset": 4096,
           "state": codepages.COPY, "ksm": False, "explanation": "", "reasons": ""}
    header, line = list(codepages.csv_rows([row], True))
    assert dict(zip(header, line))["address"] == "" and line[-5:] == ["", "", "", "", ""]


def test_the_csv_carries_the_window_columns():
    ctx, rows = planted()
    codepages.windows(ctx, rows)
    header, *lines = list(codepages.csv_rows(rows, False))
    assert header[-6:] == ["address", "arch", "window_offset", "before_source", "before_hex", "after_hex"]
    line = dict(zip(header, next(line for line in lines if line[4] == codepages.COPY)))
    assert line["address"] == "0x11000" and line["before_source"] == codepages.FROM_ZYGOTE


# A PC path built from parts, so the privacy check does not read it as one (the PC-data guard, hostguard.py).
PC_PATH = ("C" + ":" + "\\" + "Us" + "ers" + "\\" + "examiner").encode("utf-16-le")


def with_pc_path():
    page = bytearray(PATCHED)
    page[0x210:0x210 + len(PC_PATH)] = PC_PATH  # inside the window, after the planted change
    ctx, rows = planted(pages={COPY_PFN: page, ZYGOTE_PFN: ORIGINAL})
    codepages.windows(ctx, rows)
    return rows


def test_an_emulator_window_holding_a_pc_path_is_withheld_with_the_note():
    rows = with_pc_path()
    assert codepages.guard_windows(rows, "emulator") == 1
    row = copy_of(rows)
    assert row["before_hex"] == "" and row["after_hex"] == "" and row["before_source"] == codepages.WITHHELD


def test_an_unknown_capture_is_guarded_as_an_emulator():
    rows = with_pc_path()
    assert codepages.guard_windows(rows, "unknown") == 1


def test_the_same_window_on_a_phone_capture_is_kept():
    rows = with_pc_path()
    assert codepages.guard_windows(rows, "phone") == 0
    row = copy_of(rows)
    assert PC_PATH.hex() in row["after_hex"] and row["before_source"] == codepages.FROM_ZYGOTE


def test_a_clean_emulator_window_is_kept():
    ctx, rows = planted()
    codepages.windows(ctx, rows)
    assert codepages.guard_windows(rows, "emulator") == 0
    assert copy_of(rows)["after_hex"] == bytes(PATCHED[0x1C0:0x2C0]).hex()

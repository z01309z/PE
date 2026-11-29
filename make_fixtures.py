import struct
from pathlib import Path
HERE = Path(__file__).resolve().parent
OUT = HERE / "fixtures"
FILE_ALIGN = 0x200
SECTION_ALIGN = 0x1000
E_LFANEW = 0x80          
CHARS_CODE = 0x60000020  
CHARS_DATA = 0x40000040  
def align_up(n, a):
    return (n + a - 1) // a * a
def section_header(name, vsize, va, rawsize, rawptr, chars):
    return struct.pack("<8sIIIIIIHHI", name.encode(), vsize, va, rawsize,
                       rawptr, 0, 0, 0, 0, chars)
def build_pe(sections):
    n = len(sections)
    hdr_end = E_LFANEW + 4 + 20 + 240 + n * 40
    size_of_headers = align_up(hdr_end, FILE_ALIGN)
    size_of_image = align_up(size_of_headers, SECTION_ALIGN) + n * SECTION_ALIGN

    code_sz = sum(align_up(len(s["data"]), FILE_ALIGN) for s in sections
                  if s["chars"] & 0x20000000)   # EXECUTE
    init_sz = sum(align_up(len(s["data"]), FILE_ALIGN) for s in sections
                  if not s["chars"] & 0x20000000)
    buf = bytearray(size_of_headers)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, E_LFANEW)
    stub = b"This program cannot be run in DOS mode.\r\r\n$"
    buf[0x40:0x40 + len(stub)] = stub
    buf[E_LFANEW:E_LFANEW + 4] = b"PE\x00\x00"
    coff_off = E_LFANEW + 4
    buf[coff_off:coff_off + 20] = struct.pack(
        "<HHIIIHH", 0x8664, n, 0x5F000000, 0, 0, 240, 0x0022)
    opt = struct.pack(
        "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
        0x20b,                 
        1, 80,                
        code_sz, init_sz, 0,  
        0x1000, 0x1000,       
        image_base(sections),
        SECTION_ALIGN, FILE_ALIGN,
        6, 0, 0, 0, 6, 0,    
        0,                    
        size_of_image, size_of_headers, 0,
        3, 0x1600,             
        0x100000, 0x1000, 0x100000, 0x1000, 
        0, 16,                 
    ) + b"\x00" * (16 * 8)    
    assert len(opt) == 240, f"optional header is {len(opt)} bytes, want 240"
    opt_off = coff_off + 20
    buf[opt_off:opt_off + 240] = opt
    tbl = bytearray()
    va = SECTION_ALIGN
    raw_ptr = size_of_headers
    layout = []
    for s in sections:
        data = s["data"]
        rawsize = align_up(len(data), FILE_ALIGN) if data else 0
        ptr = raw_ptr if rawsize else 0
        layout.append((data, rawsize, ptr))
        tbl += section_header(s["name"], len(data), va, rawsize, ptr, s["chars"])
        va += SECTION_ALIGN
        raw_ptr += rawsize
    tbl_off = opt_off + 240
    buf[tbl_off:tbl_off + len(tbl)] = tbl
    out = bytearray(buf)
    for data, rawsize, ptr in layout:
        if rawsize:
            out += data.ljust(rawsize, b"\x00")
    return bytes(out)
def image_base(sections):
    return 0x140000000
FIXTURES = {
    "normal.exe": [
        {"name": ".text", "chars": CHARS_CODE, "data": b"\xc3" * 16},
        {"name": ".rdata", "chars": CHARS_DATA, "data": b"plain fixture, nothing to see here"},
        {"name": ".data", "chars": CHARS_DATA, "data": b"\x00" * 32},
    ],
    "upx_packed.exe": [
        {"name": "UPX0", "chars": CHARS_CODE, "data": b""},
        {"name": "UPX1", "chars": CHARS_CODE, "data": b"UPX!" + b"\x11" * 96},
    ],
    "mpress.exe": [
        {"name": "MPRESS1", "chars": CHARS_CODE, "data": b"\x11" * 64},
        {"name": "MPRESS2", "chars": CHARS_DATA, "data": b"\x00" * 16},
    ],
    "themida.exe": [
        {"name": ".text", "chars": CHARS_CODE, "data": b"\xc3" * 16},
        {"name": ".themida", "chars": CHARS_CODE, "data": b"\x11" * 64},
    ],
    "vmp.exe": [
        {"name": ".text", "chars": CHARS_CODE, "data": b"\xc3" * 16},
        {"name": ".vmp0", "chars": CHARS_CODE, "data": b"\x11" * 64},
        {"name": ".vmp1", "chars": CHARS_CODE, "data": b"\x11" * 64},
    ],
    "enigma.exe": [
        {"name": ".text", "chars": CHARS_CODE, "data": b"\xc3" * 16},
        {"name": ".rdata", "chars": CHARS_DATA, "data": b"Enigma Protector\x00"},
    ],
    "deep_upx_fp.exe": [
        {"name": ".text", "chars": CHARS_CODE, "data": b"\xc3" * 16},
        {"name": ".rdata", "chars": CHARS_DATA,
         "data": b"\x00" * 0x7C00 + b"UPX!" + b"\x00" * 32},
    ],
}
def main():
    OUT.mkdir(exist_ok=True)
    try:
        import pefile
    except ImportError:
        pefile = None
    for name, sections in FIXTURES.items():
        blob = build_pe(sections)
        path = OUT / name
        path.write_bytes(blob)
        note = ""
        if pefile is not None:
            try:
                pe = pefile.PE(data=blob)
                names = [s.Name.decode().rstrip("\x00") for s in pe.sections]
                note = f" (pefile OK: {', '.join(names)})"
            except Exception as e:
                note = f" (pefile parse warning: {e})"
        print(f"wrote {path}  {len(blob)} bytes{note}")
    print("\nfixtures ready run tests/test_rules.py next")
if __name__ == "__main__":
    main()
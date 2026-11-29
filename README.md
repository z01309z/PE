# PE
Static triage tool for Windows PE files. Headers, imports, sections, resources,
version info, rich header, embedded PE carving, framework fingerprints
(Rust / Electron / Tauri), optional capstone disassembly, and YARA -- all in
one JSON report.
The target file is never executed. Everything is read-only parsing.
This started as a throwaway script for quickly figuring out what a binary
actually is before deciding it's worth a deeper look. It grew. One lesson is
baked into everything it does: bare strings lie. A packer rule that fires on
the substring "MPRESS" will match every app that ever prints a
`COMPRESSION_ERROR`. There's a whole write-up about that in
[docs/case-study-mpress-fp.md](docs/case-study-mpress-fp.md).
## requirements
- Python 3.8+
- `pip install pefile capstone yara-python` (pefile is required; capstone and
  yara-python are technically optional but you want both)
## usage
```
python PE.py name.exe               
python PE.py name.exe -o report.json   
python PE.py name.exe --yara rules.yar  
python PE.py name.exe --no-disassembly   
python PE.py name.exe --extract-embedded-pes
python PE.py name.exe -o "report_v6.json" --extract-overlay --extract-embedded-pes --yara "rules.yar"
```

| flag | what it does |
| --- | --- |
| `-o, --output` | write the complete JSON report to a file |
| `--yara FILE` | compile an extra rules file alongside the built-in triage rules |
| `--disasm-limit N` | cap total disassembled instructions (default: unlimited) |
| `--no-disassembly` | skip disassembly. a 13 MB Tauri app produces a ~460 MB report with unlimited disassembly, so use this unless you actually need it |
| `--extract-overlay` | dump the overlay to `<name>.overlay.bin` |
| `--overlay-dir DIR` | where overlay dumps go |
| `--extract-embedded-pes` | write validated embedded PE candidates to disk |

## what's in the report

- headers, sections, imports, exports, rich header, resources, TLS callbacks,
  overlay, version info, security directory
- `packer_detection` -- entropy and section-layout heuristics, tagged
  `low_structural_heuristic` on purpose. High entropy in `.rdata`/`.rsrc` is
  *normal* for Tauri/Rust apps, so treat this section as a hint, never a verdict
- `framework_fingerprints` -- tiered. Real markers (crate registry paths,
  `tauri-x.y.z` crate names) get `high` confidence; bare substrings like
  "electron" land in `possible_indicators` with `possible_only_not_confirmed`
- `yara` -- built-in triage rules plus your external file. The report records
  the external rules file's sha256, so a report always tells you exactly which
  rules produced it
- `disassembly` -- optional, full executable sections via capstone
- `embedded_pe_carving` -- MZ/PE candidates with their parsed header values,
  and trailing bytes kept separate and explicitly marked unattributed instead
  of silently glued onto the carved PE

## the yara rules

`rules.yar` ships 11 triage rules. They are indicators, not verdicts -- a match
means "look here", not "this is malware".

The packer rule deserves a special mention because it bit me once: it used to
match loose substrings (`MPRESS`, `UPX0`, 4-byte `UPX!`) anywhere in the file,
which is a great way to generate false positives in megabytes of compressed
Rust/Tauri content. It now requires structural evidence:

- known packer section names (`UPX0-2`, `MPRESS1/2`, `.aspack`, `.themida`,
  `.vmp0/1`, `.enigma1/2`, ...) read from the actual section table via the YARA
  `pe` module
- or `UPX!` at a plausible header position (`0x40..0x1000`, where UPX writes
  its `l_info` magic)
- or the `Enigma Protector` branding string

The sha256 of `rules.yar` is printed by the test suite and recorded in every
report, so results stay reproducible.

## tests

```
python tests/make_fixtures.py  
python tests/test_rules.py      
```

`make_fixtures.py` hand-packs minimal PE32+ images with plain `struct` -- no
dependencies, nothing real or sensitive. The `deep_upx_fp.exe` fixture is the
regression test for the case study: a clean PE with `UPX!` buried at offset
`0x8000` must **not** fire the packer rule. The old substring rule does.

## limitations

- static analysis only. A loader that unpacks itself at runtime looks like
  exactly whatever its stub looks like
- entropy heuristics false-positive on Rust/Tauri/Go binaries all the time.
  That's why they're labeled low confidence
- fingerprinting is heuristic. Confirmed detections require real markers, not
  substrings
- this is not antivirus and doesn't try to be. It tells you what a file looks
  like; you decide what that means

## license

MIT -- see [LICENSE](LICENSE).

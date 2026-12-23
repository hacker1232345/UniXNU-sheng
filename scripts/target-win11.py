#!/usr/bin/env python3
"""Build-only isolated root target for the existing sheng win11 partition.
Fails closed on an unsupported submodule revision or unexpected source contents.
Never accesses a device or writes GPT. Keep Android userdata out of all root/log paths.
"""
from pathlib import Path
import subprocess
root = Path(__file__).resolve().parent.parent / "drivers/ShengUfs"
assert subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip() == "d9cdb02ce0f9a601224612cbbc791dc71c101801"
def replace(file, old, new):
    path = root / file
    text = path.read_text()
    if text.count(old) != 1:
        raise SystemExit(f"Unexpected source: {file}")
    path.write_text(text.replace(old, new), encoding="utf-8")
replace("RootLayout.h", 'static const char wanted[] = "userdata";', 'static const char wanted[] = "win11";')
replace("RootLayout.h", '"duplicate userdata partition"', '"duplicate win11 partition"')
replace("RootLayout.h", '"no userdata partition"', '"no win11 partition"')
# Root reader, persistent Data, log and export windows all derive from the selected layout.
replace("tests/RootLayout.cpp", 'for(unsigned i=0;i<8;++i)entries[56+2*i]="userdata"[i];',
        'for(unsigned i=0;i<5;++i)entries[56+2*i]="win11"[i];')
replace("tests/RootLayout.cpp", '  expect([]{},true,0);',
'''  expect([]{},true,0);
  // Android userdata exists alongside win11: only the win11 root manifest may be read.
  expect([]{
    uint8_t *a=entries+128;
    a[0]=3; a[16]=4; put64(a+32,6); put64(a+40,7);
    for(unsigned i=0;i<8;++i)a[56+2*i]="userdata"[i];
  },true,0);
  // With only Android userdata, refuse before reading any manifest, even if it looks valid.
  fixture();
  memset(entries+56,0,72);
  for(unsigned i=0;i<8;++i)entries[56+2*i]="userdata"[i];
  checksums();
  {
    RootLayout layout; const char *why=nullptr; const unsigned before=reads;
    assert(!findRootLayout(&layout,&why));
    assert(reads-before==2);
  }''')
replace("tests/root_path_fixture.py", "entries[56:74]='userdata\\0'.encode('utf-16-le')",
        "entries[56:68]='win11\\0'.encode('utf-16-le')")
print("Patched pinned ShengUfs: only win11 target, Android userdata refused.")

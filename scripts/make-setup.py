# Builds dist/NetVeto-setup.exe: the tray program with the other files appended to its end.
# The tray finds them there (see `payload` in src/win/tray.rs) and installs from them, so users
# download one file. Run after `cargo build --release`: python3 scripts/make-setup.py
import glob, hashlib, os, struct, sys

REL = 'target/x86_64-pc-windows-gnu/release'
loader = sorted(glob.glob('.cargo-home/registry/src/*/webview2-com-sys-*/x64/WebView2Loader.dll'))[-1]
FILES = [
    ('netveto-engine.exe', f'{REL}/netveto-engine.exe'),
    ('netveto-monitor.exe', f'{REL}/netveto-monitor.exe'),
    ('WebView2Loader.dll', loader),
    ('README.txt', 'res/README.txt'),
    ('LICENSE.txt', 'LICENSE'),
    ('THIRD-PARTY-NOTICES.txt', 'THIRD-PARTY-NOTICES.md'),
]
MAGIC = b'NVSETUP1'

tray = open(f'{REL}/netveto-tray.exe', 'rb').read()
out = bytearray(tray)
offset = len(out)
for name, src in FILES:
    data = open(src, 'rb').read()
    if name.endswith('.txt'):
        data = data.replace(b'\r\n', b'\n').replace(b'\n', b'\r\n')  # Notepad-friendly line ends
    n = name.encode()
    out += struct.pack('<H', len(n)) + n + struct.pack('<Q', len(data)) + data
out += MAGIC + struct.pack('<Q', offset)

os.makedirs('dist', exist_ok=True)
path = 'dist/NetVeto-setup.exe'
open(path, 'wb').write(out)
digest = hashlib.sha256(out).hexdigest()
open(path + '.sha256', 'w').write(f'{digest}  NetVeto-setup.exe\n')
print(f'{path}: {len(out):,} bytes, sha256 {digest}')

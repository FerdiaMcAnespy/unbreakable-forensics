# Real DEX test fixture

`classes.dex.hex` holds a small, real DEX file (`classes.dex`), written as hexadecimal text, 32 bytes to a line, made from my own Java class, [src/uk/uf/fixture/Hello.java](src/uk/uf/fixture/Hello.java). It is test data only: no capture, phone, emulator or app took part. The class has a `main` method, the string constant `UF-FIXTURE-DEX`, a method that builds a `java.net.URL` from an invented address (nothing is fetched), and a method that is never called and refers to `Runtime.exec`, so the sensitive API list of `reverse-process` has one row to find (`java.net.URL` is not on that list).

It exists because a real decompiler needs a complete DEX. The synthetic DEX that `tests/test_reverse_dex.py` builds has no class data or code: the tool's own DEX reader reads it, but JADX 1.5.7 refuses it (it reports that loading failed with no classes to decompile). The clean install workflow (`.github/workflows/installer-full.yml`) hands this file to JADX instead.

It is kept as text because the privacy check (`scripts/privacy_check.py`) refuses every binary file other than a picture, since a binary file could be a capture or a dump. The workflow and the tests turn it back into bytes with Python's `bytes.fromhex`. The unit tests keep the synthetic builder.

## How it was built

On my PC, 12 December 2026, with nothing downloaded:

- `javac` 25.0.5.1 (Eclipse Temurin JDK 25.0.5.1+2, the build bundled in the all-in-one package) <!-- privacy-check: allow -->
- `d8` 8.10.9-dev (build a7ad18a70460b799d0482e497c109a75bf7f91de), from the Android SDK build-tools 36.0.0

From the repository root, in PowerShell, with `$jdk` the JDK folder and `$out` an empty folder:

```
& "$jdk\bin\javac.exe" --release 8 -Xlint:-options -d "$out\classes" tests\fixtures\dex\src\uk\uf\fixture\Hello.java
$env:JAVA_HOME = $jdk
& "$env:LOCALAPPDATA\Android\Sdk\build-tools\36.0.0\d8.bat" --release --min-api 21 --output "$out\dex" "$out\classes\uk\uf\fixture\Hello.class"
```

Then, in Python, `Path('classes.dex.hex').write_text(''.join(h[i:i + 64] + '\n' for i in range(0, len(h), 64)))` with `h = Path('classes.dex').read_bytes().hex()`; the file `classes.dex` itself is not committed.

Two d8 runs on the same class file gave the same bytes. `d8` writes its own version into the file as the string `~~D8{...}`.

## The file

- `classes.dex`: 1,560 bytes, DEX version 035 (49 lines of hex in `classes.dex.hex`)
- SHA-256 of the bytes, not of the hex text: `fb7d9f326ba39d24e29bede65623224da51ebbc30b9c9259abf6387b262b21a0`

`tests/test_reverse_dex_fixture.py` checks this hash and that the tool's DEX reader reads the file whole.

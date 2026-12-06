Ghidra Firmware Utilities
=========================

Various modules for [Ghidra][1] to assist with PC and embedded firmware reverse engineering.
This was accepted as a [coreboot project for GSoC 2019][2].

## Features
### PCI option ROM loader
 - Implements a FS loader for PCI option ROMs (handles hybrid ROMs with
   multiple images, e.g. legacy x86 + UEFI)
 - Loads UEFI executables from PCI option ROMs (including compressed images)
 - Defines the entry point function and various header data types for legacy
   x86 option ROMs

### Firmware image loader
 - Implements a FS loader for Flash Map (FMAP) images and Intel Flash
   Descriptor (IFD) images (shows flash regions)
 - Implements a FS loader for Coreboot Filesystem (CBFS) images (displays
   included files and handles compression)
 - Implements a FS loader for UEFI firmware volumes and nested firmware
   filesystem (FFS) file/FFS section parsing

 - Opens authenticated TP-Link Cloud SafeLoader RSA-2048 firmware, including
   linked metadata records and textual SafeLoader partition tables
 - Reconstructs static and dynamic UBI volumes from complete, ECC-free UBI images
   without copying their eraseblocks into a second image

### Terse Executable (TE) loader
 - Implements a binary loader for TE binaries (frequently used in UEFI PI)

### UEFI helper script
 - Includes data type libraries for base UEFI types (taken from EDK2 MdePkg)
 - Fixes the signature of the entry point function
 - Defines known GUIDs in the binary's .data/.text segments
 - Locates and defines global copies of UEFI table pointers (gBS/gRT/gST/etc)

## Building & Installation
Ghidra 12.0 requires JDK 21 or newer; Ghidra 12.2 builds require JDK 25.
Use a JDK compatible with the selected Ghidra release.

Ghidra's standard Gradle build system is used. Set the `GHIDRA_INSTALL_DIR`
environment variable before building, or set it as a Gradle property (useful
for building in an IDE):

### Environment variable
```bash
$ export GHIDRA_INSTALL_DIR="/path/to/ghidra"
$ ./gradlew
```

### Gradle property
```bash
echo GHIDRA_INSTALL_DIR=/path/to/ghidra > gradle.properties
```

> [!NOTE]
> `GHIDRA_INSTALL_DIR` should point to the directory which contains
> `support/buildExtension.gradle`. For example, users of the
> [Flathub package][3] should use
> `/var/lib/flatpak/app/org.ghidra_sre.Ghidra/current/active/files/lib/ghidra`.

The module ZIP will be output to `dist/`. Use **File > Install Extensions** and
select the green plus to browse to the extension. Restart Ghidra when prompted.

For proper functionality, the plugin should be built with the same JRE used
by your Ghidra installation. If you have multiple Java runtime environments
installed, select the correct JRE by setting the `JAVA_HOME` environment
variable before building.


## Development and Java quality checks

Run the normal Gradle verification lifecycle before committing Java changes:

```bash
./gradlew --no-daemon -PGHIDRA_INSTALL_DIR=/path/to/ghidra check
```

`check` runs the JUnit 6 regression tests and javac's portable lint
checks with warnings treated as errors. `buildExtension` depends on `check`.

CI also calls the [shared Java quality module](https://github.com/codeandsolder/ci-workflows/blob/main/.github/workflows/java-quality.yml),
which detects all Git-tracked Java sources (including `ghidra_scripts`) and
enforces the centrally maintained **228-rule strict PMD quality gate** with
zero accepted warnings. The rules and PMD dependency are
defined only in shared CI, rather than duplicated in this repository.
All test fixtures are synthetic and require no firmware sample or Ghidra GUI.

## Usage
### PCI option ROM loader
Add a PCI option ROM to a Ghidra project. Legacy x86 option ROMs can be
directly loaded for analysis. Ensure that the binary format is set to
**x86 PCI Option ROM**, and import the binary.

UEFI option ROMs or option ROMs that contain more than one image should be
imported using the filesystem loader. When prompted to select an import mode,
select **File system**. The images contained within the option ROM will be
displayed, and can be imported for analysis. Legacy x86 images will be handled
the x86 PCI Option ROM loader, and UEFI images will be handled by the PE32
loader (compression is supported). Information for each image can be displayed
by selecting **Get Info** in the right-click menu.

### Firmware image loader
Add a supported firmware image to a Ghidra project. The firmware image loader
supports Intel images with a Flash Descriptor, coreboot images with a FMAP/CBFS
layout, and UEFI firmware volumes. The **File system** import mode can be used
to view embedded files within the specified firmware image.

Note that some UEFI firmware images may store nested firmware volumes within
freeform/raw files (or freeform/raw FFS sections). Such files can be imported
as firmware volumes by selecting **Open File System** in the right-click menu
for the specified freeform/raw file. If no nested firmware volume is found, an
error message will be displayed (`No file system provider for...`).

### TP-Link Cloud and NAND UBI
Import the original router firmware using **File system**. The Cloud provider
verifies the vendor signature before decrypting with the standard Java crypto
provider, then exposes partition metadata and payloads. Open the nested
`flash.ubi` filesystem to access the kernel and root filesystem volumes, and
open the rootfs as SquashFS using Ghidra's built-in provider.

Validated against Archer BE800 V1 firmware 1.1.4 and 1.3.3. The bundled public
verification key comes from TP-Link's published [BE800 GPL source archive](https://static.tp-link.com/upload/gpl-code/2023/202305/20230517/GPL_Archer_BE800v1.tar.gz),
U-Boot nvrammanager `nm_fwup.c`; SubjectPublicKeyInfo DER SHA-256:
`f439e2f12cecda69c749c1d4b65424cfaee55fffa17d189cac51894a3940937f`.
The parser follows the published [TP-Link firmware research](https://github.com/robbins/tp-link-decrypt)
and RFC 8017; the implementation is independent Java code.

Unknown signing keys, other Cloud variants, and ambiguous or incomplete UBI
dumps are rejected rather than guessed. The UBI provider checks eraseblock and
volume-table CRCs, both table copies, and static volume data CRCs. Raw NAND OOB,
ECC correction, interrupted updates, duplicate or sparse LEB recovery, and
UBIFS directory parsing are outside this provider's current scope.

### UEFI helper script
The helper script is included in the plugin's ghidra_scripts directory, which
should be automatically added to the list of script directories in Ghidra.

Run the UEFI helper script by selecting UEFIHelper.java in the Script Manager
window (accessed from **Window -> Script Manager**).

To modify the UEFI data type library, modify the PRF template in
`data/gen_prf.sh` as necessary and generate new PRF files. Open the generated
PRF file in **File -> Parse C Source**. Build the updated data type library
by selecting **Parse to File...**. Overwrite the original data type libraries
in `data` and rebuild the plugin.

### MCS-51 firmware analysis
Import raw 8051 CODE at address zero using the MCS-51 processor. For ASM2464
update images, run `SplitAsmediaFirmware.java` to validate the length, additive
checksum and CRC32 and extract the two CPU-addressed bank views. Import each
separately. The common lower 32 KiB is duplicated; dynamic code-bank switching
is not modeled by the split views.

Run `Mcs51FirmwareAnalysis.java` after auto-analysis to seed unconditional-jump interrupt
vectors, identify Keil C51 inline DWORD literals and recover inline switch
tables. The helper signatures and complete table bounds are checked before
modifying code; conflicting user symbols and outside references are preserved.

Run `Mcs51RepairRuntimeReturns.java --disable-discovery` on an analyzed
MCS-51 firmware project if automatic no-return inference truncates callers of
ordinary Keil runtime helpers. The script recognizes complete returning
MOVX/indirect RAM transfers and generic pointer load/store helpers (including
verified extended-memory tail targets). It repairs only exact function bodies
with default/analysis signatures and normal ACALL/LCALL instructions; genuine
tail jumps and user-defined signatures are preserved. The explicit option
disables Ghidra's "Non-Returning Functions - Discovered" analyzer for this
program, preventing false metadata from being recreated. Other analyzers remain
enabled. Without the option, discovery must already be disabled.

For banked ASM2464 images, run `AsmediaBankedAnalysis.java` with the original
update container, imported bank number (0 or 1), and a fresh report directory.
It verifies the imported bytes, resolves the stack-based far-call veneers,
seeds the actual targets in the selected bank, and exports bank-qualified
veneer and call-site tables. It does not create false cross-bank Ghidra
references or equate code at the same address in different banks.

Run `Mcs51MmioReport.java` to export decoded immediate DPTR loads, local MOVX
reads/writes, recognized contiguous register-transfer helpers (both directions),
validated switch-table candidates, helper addresses, call graph, and decompiled
candidate functions. Use `--all-functions` after the label-file argument to
include all discovered functions. Use a fresh
report directory to avoid mixing analysis runs. Headless usage accepts the report directory and optionally a text
file of `NAME EXTMEM:address` register labels (use `-` for no labels).
The optional `--bank0-xrefs` argument adds read/write references to EXTMEM
only when the analyst knows that bank zero is active. The report includes
the DPTR-load origin for each access and traces deterministic direct-register
updates. It is static and reports 16-bit DPTR values, not verified physical
addresses or dynamic XDATA bank selection. It does not interpret register
semantics.

### Related projects
These are some interesting projects related to UEFI reversing:
 - [efiXplorer][4] - IDA plugin for UEFI firmware analysis and reverse
   engineering automation
 - [Ghidra-EFI-Byte-Code-Processor][5] - EFI Byte Code (EBC) processor module
   for Ghidra

## License
Apache 2.0, with some exceptions:
 - `src/efidecompress/c/efidecompress.c`: BSD

## Credits
`src/efidecompress/c/efidecompress.c` is a lightly modified version of
[Decompress.c][6] from uefi-firmware-parser (which itself is derived from
[the original in EDK2 BaseTools][7]).

The IFD FS loader in `src/main/java/firmware/ifd` used the parser from
[UEFITool][8] as a reference.

The GUID database in `data/guids.csv` is taken from [UEFITool][9].

The UEFI data type libraries in `data/uefi_*.gdt` were generated with
`data/gen_prf.sh`, which is partially based off the UEFI parser definition
from [a Ghidra pull request by wrffrz][10]. These data type libraries use
headers from [EDK2 MdePkg][11].

[GhidraVitaLoader by xerpi][12] was used as a reference for some parts of the
UEFI helper script.

[1]: https://ghidra-sre.org/
[2]: https://summerofcode.withgoogle.com/projects/#6413737605464064
[3]: https://flathub.org/en/apps/org.ghidra_sre.Ghidra
[4]: https://github.com/binarly-io/efiXplorer
[5]: https://github.com/meromwolff/Ghidra-EFI-Byte-Code-Processor
[6]: https://github.com/theopolis/uefi-firmware-parser/blob/21106baf019db9dcd046a3c01ee7b32212de45a5/uefi_firmware/compression/Tiano/Decompress.c
[7]: https://github.com/tianocore/edk2/blob/2e351cbe8e190271b3716284fc1076551d005472/BaseTools/Source/C/Common/Decompress.c
[8]: https://github.com/LongSoft/UEFITool
[9]: https://github.com/LongSoft/UEFITool/blob/f863caac9df1c5258e9bcc0441a695b6a3bbaf7c/common/guids.csv
[10]: https://github.com/NationalSecurityAgency/ghidra/pull/501#issuecomment-498374810
[11]: https://github.com/tianocore/edk2/tree/d21e5dbbbf11589113d39619b3e01eb1e8966819/MdePkg/Include
[12]: https://github.com/xerpi/GhidraVitaLoader

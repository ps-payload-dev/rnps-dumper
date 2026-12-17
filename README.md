# rnps-dumper

Decrypts every React Native (RNPS) bundle on a PS4 or PS5, along with the system's Mono assemblies, executables and RCO resources, and saves them to `/data/rnps_dumps`.

By ItsJokerZz.

## Use

1. Start an ELF loader on the console (port 9021, for example elfldr).
2. Send the payload for your console:
   - PS5: `bin/rnps-dumper-ps5.elf`
   - PS4: `bin/rnps-dumper-ps4.elf`
3. Wait for the "RNPS dumper: N files decrypted" notification. It takes about half a minute.
4. Copy `/data/rnps_dumps` off the console over FTP.

Sending a payload from a PC:

```
nc -q0 <console-ip> 9021 < bin/rnps-dumper-ps5.elf
```

## Output

The dumper mirrors the system paths under `/data/rnps_dumps`:

```
/data/rnps_dumps/
  dump.json                                   index of every file and its result
  dump.log                                    one line per file
  system_ex/rnps/apps/NPXS40002/main.jsbundle decrypted bundle
  system_ex/rnps/apps/NPXS40002/manifest.json copied as is
  ...
```

Each decrypted bundle keeps its `RNPSHEDR` container header; only the payload is decrypted, in place, so the file stays the same size. The payload is either a Metro RAM bundle (magic `E5 D1 0B FB`), Hermes bytecode or plain JavaScript.

`dump.json` example:

```json
{
  "tool": "rnps-dumper",
  "target": "ps5",
  "state": "done",
  "decrypted": 63,
  "failed": 0,
  "files": [
    {"path": "/system_ex/rnps/apps/NPXS40002/main.jsbundle", "size": 4231168, "status": "decrypted"}
  ]
}
```

`state` is `running` while the payload works and `done` when it has finished, so tools can poll it over FTP. File `status` is `decrypted`, `plain` (a bundle that was not encrypted), `copied` (manifests) or `failed` with an `error`.

The system files come from the same folders Mono Explorer reads: `/system/common/lib`, `/system_ex/common_ex/lib`, and every app under `/system_ex/app`, `/system/vsh/app` and `/system/vsh` (the app folder itself and its `psm/Application`, plus `psm/Application/resource`). It takes `.dll.sprx`, `.exe.sprx`, `.sdll`, `.sexe`, `_aot.sprx`, `.dll`, `.exe` and `.rco` files. SELF files are written as the plain ELF inside them, other files are copied as they are. Their `status` is `decrypted`, `plain` or `copied` (RCO files).

## How it works

The console decrypts bundles with its secure processor through `/dev/rnps`, the same way ShellUI does (`ReactNative.PUI` `JavaScriptBundleDecryptor` calling `DecryptRnpsBundle` in `libNativeExtensions.sprx`).

| | PS5 | PS4 |
|---|---|---|
| ioctl | `0xC0105203` | `0xC0205203` |
| argument | `{ buffer, size, result }` | `{ buffer, size, pad, montgomery, result, pad }` |
| initial result | `0x800F1225` | `0x800F1125` |

The buffer is decrypted in place and `result` becomes 0 on success. On PS4 the call also needs `R^2 mod N` (2^4096 mod N, 256 bytes, big endian) for the RSA-2048 modulus N of the bundle's release certificate. The certificate offset and size are at `+20` and `+24` in the `RNPSHEDR` header.

If the first call is refused, the payload retries once with a system authid (ShellUI on PS5, ShellCore on PS4) and restores its own authid when it is done.

SELF files are rebuilt into ELFs the way [ftpsrv](https://github.com/ps-payload-dev/ftpsrv) serves them: the ELF and program headers are copied and each encrypted or compressed segment is mapped through the kernel's SELF pager, which decrypts it. On PS4 that is `mmap` with `MAP_SELF`; on PS5 the vnode pager slot is pointed at the SELF pager for the one `mmap` call and restored right after.

## Build

Needs [ps-payload-sdk](https://github.com/ps-payload-dev/sdk) (`/opt/ps-payload-sdk/ps5` and `/opt/ps-payload-sdk/ps4` by default).

```
make            # bin/rnps-dumper-ps5.elf and bin/rnps-dumper-ps4.elf
make run-ps5 PS5_HOST=<ip>
make run-ps4 PS4_HOST=<ip>
```

## Files

| File | |
|---|---|
| `source/rnps.c`, `source/rnps.h` | decryption, file and notification helpers |
| `source/dumper.c` | rnps-dumper: walks `/system_ex/rnps`, `/system/rnps` and the system library and app folders, writes `/data/rnps_dumps` |
| `source/self.c`, `source/self.h`, `source/self-prospero.c`, `source/self-orbis.c` | SELF to ELF, from ftpsrv |
| `source/io.c`, `source/io.h`, `source/sha256.c`, `source/sha256.h` | file helpers and SHA-256, from ftpsrv |

## License

GNU General Public License v3.0 or later; see [LICENSE](LICENSE) and REUSE.toml.
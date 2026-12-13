# rnps-dumper

Decrypts every React Native (RNPS) bundle on a PS4 or PS5 and saves the plain bundles to `/data/rnps_dumps`.

By ItsJokerZz.

## Use

1. Start an ELF loader on the console (port 9021, for example elfldr).
2. Send the payload for your console:
   - PS5: `bin/rnps-dumper-ps5.elf`
   - PS4: `bin/rnps-dumper-ps4.elf`
3. Wait for the "RNPS dumper: N bundles decrypted" notification. It takes a few seconds.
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

## How it works

The console decrypts bundles with its secure processor through `/dev/rnps`, the same way ShellUI does (`ReactNative.PUI` `JavaScriptBundleDecryptor` calling `DecryptRnpsBundle` in `libNativeExtensions.sprx`).

| | PS5 | PS4 |
|---|---|---|
| ioctl | `0xC0105203` | `0xC0205203` |
| argument | `{ buffer, size, result }` | `{ buffer, size, pad, montgomery, result, pad }` |
| initial result | `0x800F1225` | `0x800F1125` |

The buffer is decrypted in place and `result` becomes 0 on success. On PS4 the call also needs `R^2 mod N` (2^4096 mod N, 256 bytes, big endian) for the RSA-2048 modulus N of the bundle's release certificate. The certificate offset and size are at `+20` and `+24` in the `RNPSHEDR` header.

If the first call is refused, the payload retries once with a system authid (ShellUI on PS5, ShellCore on PS4) and restores its own authid when it is done.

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
| `source/dumper.c` | rnps-dumper: walks `/system_ex/rnps` and `/system/rnps`, writes `/data/rnps_dumps` |

## License

GNU General Public License v3.0 or later; see [LICENSE](LICENSE) and REUSE.toml.
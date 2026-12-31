# etaHEN source code

See the [main README](https://github.com/etaHEN/etaHEN#readme) for features, settings and how to load etaHEN.

## Building

Run this from the folder that contains `scripts`.

You need Linux (or WSL), clang, CMake, Ninja, Python 3, `lzma` or `xz`, and a [PS5 payload SDK](https://github.com/ps5-payload-dev/sdk) that supports your firmware. Older SDK builds crash on 14.42.

```bash
export PS5_PAYLOAD_SDK=/path/to/ps5-payload-sdk
bash scripts/build.sh --release
```

The script downloads kstuff-ng-p2k 1.06.4 and checks it. The finished payload is `build/bin/etaHEN.elf`.

Dependencies are described in `extern/README.md`, and the PC tests in `util/tests/README.md`.

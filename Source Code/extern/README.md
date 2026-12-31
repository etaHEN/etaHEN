# Third-party dependencies

Everything in this directory is maintained outside etaHEN. Keeping external
code here keeps the other folders exclusively first-party code.

| Path | Form | Role in etaHEN |
|------|------|------------------|
| [`7zip-sdk/`](7zip-sdk/) | Vendored source | LZMA support used by the unpacker |
| [`cJSON/`](cJSON/) | Vendored source | JSON parsing and serialization |
| [`cheat_support/`](cheat_support/) | Vendored source | AES, base64, miniz and SHA-256 used by cheat parsers |
| [`keystone/`](keystone/) | Headers + prebuilt archive | ShnExt assembly support |
| [`ftpsrv/`](ftpsrv/) | Vendored source (`nexgen`) | PS5 FTP source module compiled into util |

Third-party file names retain their upstream spelling even when it differs
from the project's snake_case convention. This keeps upstream updates easy to
review.

Source-built or downloaded fallback dependency blobs are cached in
`.cache/dependencies/` and ignored by Git. `scripts/sync_dependencies.sh`
stages the required bootstrapper input from that cache; generated blobs do not
belong in the source tree.

`ftpsrv` uses a pinned `nexgen` source revision and is compiled as a module in
`util.elf`. Its adapter exposes a stop latch so the util facade can restart the
listener when the user changes the port or disables the service.

## Runtime-only external dependency

[ps5-payload-dev/elfldr](https://github.com/ps5-payload-dev/elfldr) on port 9021
is supplied by the runtime environment for the initial bootstrap.

```bash
./scripts/sync_dependencies.sh
```

# Draft: Hermes download quarantine

This is a component, not a registered or deployed Hermes integration. Sentinel's pre-tool hook sees the URL and authorization decision, not the downloaded bytes. Existing remote-image approvals and Hermes URL protections are unchanged. Do not enable a broad private-network exception for this component.

A runtime integration must pass a bounded download stream into the gate before any image decoder or model sees it. The gate quarantines the bytes in memory (hard cap 8 MiB) and releases only the exact immutable snapshot after an explicit clean verdict. Detection, malformed reply, download error, timeout, scanner unavailability and empty or oversized files never release. The quarantine itself writes no image file; the local scanner can use a private temporary directory. This gate is not a network sandbox or a format validator. The caller must control destination, time and concurrency, and apply its bounded raster decoder to the released snapshot. Start with JPEG and PNG and preserve existing pixel limits.

## Queue and resource limits

The default process-wide queue allows one active operation and at most two FIFO waiters, each for up to 15 seconds. Admission happens before consuming the input iterator so excess or expired requests do not stage any bytes or call the scanner. An active slot is held until the stream and scan finish or fail. The waiting cutoff is separate from the ClamAV subprocess timeout. No scan, queue or download error releases image bytes.

The future consumer must submit lazy input before buffering, cap task creation and download duration, and run this blocking gate off the async event loop. Share one queue for all relevant work in that process; multi-process Hermes needs a single shared scanner worker or an independently enforced host-wide limit. With a caller cancellation, do not deliver any result from the canceled request and do not start another scan until the active scanner exits. The standalone queue is not a runtime integration.

## Simulated handoff

`demo/image_handoff.py` rehearses the boundary using synthetic streams, a fake scan verdict and a fake cache/decoder. It performs no network or Hermes calls. It checks capacity before starting a worker, starts the lazy stream only after the shared gate admits it, and delivers bytes only on the still-live awaiting task after a clean result. A canceled or expired caller marks the request abandoned and cannot publish a late clean result. Shutdown also discards a clean result that has not yet been delivered, even if its worker has already exited. A blocked worker retains its slot until it actually exits, so cancellation cannot multiply simultaneous work. The synthetic stream is closed when the worker exits.

Rehearsal tests cover successful byte-identical delivery, refusals, truncated downloads, a canceled download, a canceled active scan with a waiting request, a late verdict after the deadline, and admission overload. These are not substitutes for validating the actual Hermes handoff before every decoder, cache, and provider. In particular, the eventual transport and scanner must have their own I/O deadlines; canceling a caller alone does not force a blocking worker to exit. Cancellation cannot undo bytes already handed off.

### Download deadline rehearsal

`demo/download_deadline.py` runs only against injected synthetic streams and a fake scanner. It gives all attempts one monotonic deadline, removes each attempt's private staged file on exit, and hands only a completed download to the isolated scan rehearsal. Tests confirm that an expired or canceled download cannot reach the scanner or simulated decoder and that the next download can use the slot. This is not the existing Hermes downloader or a substitute for its URL, socket, and stream controls.

A live integration should retain per-read timeouts and use one overall deadline across connection setup, redirects, reads, and retries. Verify that cancellation closes the actual response and removes staged data before making the slot available. The download deadline is separate from the scan's deadline.

## Scanner contract

The adapter runs a fixed standalone ClamAV scan using the file bytes on standard input, not a daemon socket or a shell. Require canonical absolute root-controlled paths for the executable, published definitions and published ClamAV CA, with no symlinks or group/world-writable ancestors. Refresh with vendor FreshClam into an unpublished directory, then publish only the verified main, daily and optional bytecode definitions as immutable versioned snapshots. Preserve each CVD’s matching versioned detached signature; pass the protected vendor CA to the scanner. CLD incremental files come from the trusted updater, and the live update state (for example freshclam.dat) never goes in the published snapshot. This intentionally rejects a typical user-writable Homebrew prefix; evaluate a managed, isolated runtime instead. Run scans unprivileged; the malware scanner itself parses untrusted input and should be resource-limited and network-isolated. Use a trusted image, package, and definition update process. No cloud scanning fallback.

The process must accept ClamAV's two-day definition freshness check, enable image scanning and alert on configured size/recursion limits. Its file limit matches the 8 MiB gate and its aggregate scan limit is 32 MiB. Release requires exit zero and precisely the clean verdict without warnings or errors. A clean result is not proof of safety. Bitdefender may remain a host layer; its automated per-file verdict has not been verified. The protected validation workflow uses only a disposable Linux runner and a generated PNG; it does not configure a target or connect this component to Hermes. Protect the managed executable and database filesystem from the agent, run a current scanner with vendor-supported definitions, and confirm both real clean and refusal behavior on the intended platform before activation.

## Integration and policy gates

- Call `quarantine_download` with a lazy stream and a `DownloadKind` selected by the entry point. Every kind defaults to the existing 8 MiB scanner ceiling. A caller may lower its cap and must keep any tighter runtime limit. Files larger than the effective cap fail closed, including videos and attachments. Envelope sizes, decoding costs, and per-format limits still belong to the runtime. The category identifies the source path and does not establish the file format. `quarantine_image` remains the image entry point.
- Introduce a supported, fail-closed Hermes handoff before downloaded bytes reach a cache, decoder, provider, or final file destination. Share a single admission queue across enabled routes. Keep this integration disabled until the actual runtime meets the validation gates below.
- A general-purpose shell with unrestricted network access is not covered. A future shell rollout would need enforced network isolation and a dedicated download path through quarantine. Checking command names or watching output folders cannot guarantee coverage. Gate existing non-shell inputs that need processing separately from any shell decision.
- Verify one clean, rejected, timeout, and scanner-unavailable case in the actual runtime before any decoding, preview, forwarding, or final file placement. Test with benign fixtures and synthetic verdicts. Confirm both macOS and Linux support independently.
- Any preapproved device exception stays off until the actual connected destination can be restricted and unapproved redirects refused without relaxing existing network controls. Approval is separate from file screening.

| Hermes path | Proposed scan boundary |
| --- | --- |
| URL images and video in `tools/vision_tools.py` | Inside `_download_media`, before staging is promoted or passed to image or video preparation. Preserve Hermes URL checks and redirect handling. |
| Gateway platform attachments | At the adapter's download boundary, before `gateway/platforms/media_cache.py` writes the cache. Audit adapter-specific clients such as LINE for paths that never reach that cache. |
| Session ingress in `gateway/session_ingress_media.py` | Before an attachment is admitted or handed to native media capture. For an attachment already downloaded by a gateway adapter, reuse a verdict only if it is bound to the exact immutable bytes. |
| MCP binary results | In the pinned runtime's `tools/mcp_tool_content.py`, after bounded base64 decoding and before cache writes for image and audio blocks and embedded resource blobs. Keep the existing encoded-size checks and confirm the call sites again when updating the Hermes pin. |

### Isolated remote image proof

`tests/integration/hermes_remote_image.patch` targets Hermes commit
`2bd378ed1b8d6bf2192cb26e0a55ff3091e6bd19` for a disposable checkout.
It puts the scan in the HTTP image resolver before MIME detection or cache
writes. The resolver retains its URL and redirect checks, requests identity
encoding, and limits the actual streamed bytes to the smaller of the Hermes
cap and 8 MiB. The image proof accepts JPEG and PNG and exercises the
existing bounded raster decoder with Pillow installed.

The proof admits one remote image, video, LINE or Signal attachment, or MCP binary block per process.
One more request can wait for up to 15 seconds. A full
queue or expired wait produces a refusal. Its 45-second deadline covers admission, fetch
and scan. An in-flight scanner retains the slot after cancellation until it
finishes, and the canceled call cannot deliver its result.

Run `tests/integration/hermes_remote_image.py` against the patched checkout
with both repository roots on `PYTHONPATH` and a disposable `HERMES_HOME`.
The test uses an HTTP fixture and does not call a model. To exercise ClamAV,
run unprivileged with `SENTINEL_CLAMSCAN`, `SENTINEL_CLAMAV_DATABASE`, and
`SENTINEL_CLAMAV_CERTS` pointing at the protected scanner layout above.
Set `SENTINEL_TEST_LIVE_HTTPS=1` to fetch the pinned public Hermes favicon
and demo MP4 through the real HTTPS client and compare the scanned and
prepared bytes against their Git blob IDs.

### Isolated remote video proof

The same patch covers the HTTP(S) branch of `_materialize_video`. An 8 MiB
raw-byte ceiling applies regardless of the advertised response length.
The shared 45-second deadline includes URL preflight, download retries,
and scanning. HTTP operations use a 30-second timeout. Size, encoding,
and policy refusals end the request immediately. The request asks for MP4
and keeps Hermes' existing downstream format handling. A clean verdict
releases the bytes to the calling task for the first cache write. Local
video and messaging attachments remain outside this proof.

The stock Sentinel plugin leaves Hermes runtime files untouched.

### Isolated LINE attachment proof

Apply `tests/integration/hermes_line_attachment.patch` to the same pinned
Hermes checkout. It covers LINE's common inbound fetch for images, audio,
video, and documents. The authorized LINE endpoint is fixed and authenticated
redirects are refused. The adapter requests identity encoding and enforces the
8 MiB ceiling while streaming, before the shared 45-second fetch-and-scan
deadline can release any bytes. The adapter's existing cache handlers receive
the exact scanned bytes. A canceled cache writer's output is discarded.

Run `tests/integration/hermes_line_attachment.py` in the same disposable
environment. The proof uses a fixture LINE response and the actual document
cache and gateway event. With the protected scanner variables set, the clean
case uses ClamAV. No LINE account or credentials are needed.

### Isolated MCP binary-results proof

Apply `tests/integration/hermes_mcp_binary.patch` and run
`tests/integration/hermes_mcp_binary.py` in the pinned checkout. Image and
audio tool-result blocks, embedded binary resources, and binary
`resources/read` results use the same admission slot. The gate checks the
base64 length before decoding and scans the decoded bytes before any cache
write. Refusals are visible in the rendered tool result. The 8 MiB scanner
ceiling and any tighter existing limits apply. This proof covers the binary
routes that materialize local cache files. Prompt rendering and arbitrary
structured data are outside its scope.

The proof reduces the limit for embedded resources and binary
`resources/read` results from 50 MiB to 8 MiB. Strict base64 validation
also refuses newline-wrapped input. The RPC deadline ends once dispatch receives the server reply.
A separate 45-second budget covers local rendering of the entire reply,
including all attachment waits and scans. Post-reply exceptions and
interrupts produce a completed-RPC notice instructing the caller to avoid automatic retries.
Completion means the server replied, not that a requested change succeeded.
A normal refusal keeps other text. Earlier individually cleared files may
already have been cached if a later block expires. This cannot resolve
an interrupted RPC before the reply arrives or an independent client timeout.

The isolated setting is based on 10 protected ClamAV runs per fixture in
disposable Linux on Studio. The observed p95 was 10.808 seconds for a
74-byte PNG and 11.230 seconds for a near-8 MiB PNG. The 15-second wait
allows one active scan to finish within that observed range. Validate tails
and time spent fetching on the intended runtime before considering production.
Apply `tests/integration/hermes_mcp_stock_tests.patch` alongside the proof
patches to exercise the 43 stock Hermes MCP image, resource, and structured
content tests. The test patch adapts direct renderer calls to await the
result and updates refusal expectations. Successful cache-path tests
inject a clean scanner verdict. The separate integration proof covers
the protected ClamAV path.

LINE refusals now produce an unavailable-attachment marker in the gateway
event. The existing cache cleanup applies if cancellation occurs after the
adapter finishes writing but while the gateway is accepting the event.


### Signal and post-reply isolation

In a fresh disposable checkout of the same Hermes pin, apply
`tests/integration/hermes_mcp_binary.patch` and
`tests/integration/hermes_signal_attachment.patch`. Put the Sentinel
and Hermes roots on PYTHONPATH and set HERMES_HOME to an empty temporary
directory. Run `python tests/integration/hermes_post_rpc_signal.py`
from Sentinel. For Hermes tests also apply both stock test patches
(MCP and Signal). These supply clean verdicts to existing success fixtures.

Only inbound signal-cli getAttachment is covered. Admission precedes
the RPC. Reject nonidentity response encodings. The JSON envelope is
limited to the base64 ceiling plus 64 KiB. Reject malformed base64
and cap decoded bytes at 8 MiB even when metadata understates the size.
This tightens the former Signal 100 MiB inbound metadata limit.
Check images, audio and documents before type inspection or caching.
Scan remuxed AAC output separately before caching. Remux work itself
is outside both scans and their deadlines. Missing attachments leave
a visible marker. This boundary cannot control storage by signal-cli
before Hermes obtains the bytes.

These tests use local fixtures, simulated scanner verdicts and mocked
Signal transport. Exercise the real adapter, scanner and cancellation
under load before considering any rollout. No trusted-host exception.

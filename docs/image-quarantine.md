# Draft: local image quarantine

This is a component, not a registered or deployed Hermes integration. Sentinel's pre-tool hook sees the URL and authorization decision, not the downloaded bytes. Existing remote-image approvals and Hermes URL protections are unchanged. Do not enable a broad private-network exception for this component.

A runtime integration must pass a bounded download stream into the gate before any image decoder or model sees it. The gate quarantines the bytes in memory (hard cap 8 MiB) and releases only the exact immutable snapshot after an explicit clean verdict. Detection, malformed reply, download error, timeout, scanner unavailability and empty or oversized files never release. The quarantine itself writes no image file; the local scanner can use a private temporary directory. This gate is not a network sandbox or a format validator. The caller must control destination, time and concurrency, and apply its bounded raster decoder to the released snapshot. Start with JPEG and PNG and preserve existing pixel limits.

## Scanner contract

The adapter runs a fixed standalone ClamAV scan using the file bytes on standard input, not a daemon socket or a shell. Require a canonical absolute path for a root-owned scanner and published definition directory, with no symlinks or group/world-writable ancestors. This intentionally rejects a typical user-writable Homebrew prefix; evaluate a managed, isolated runtime instead. Run scans unprivileged; the malware scanner itself parses untrusted input and should be resource-limited and network-isolated. Use a trusted image, package, and definition update process. No cloud scanning fallback.

The process must accept ClamAV's two-day definition freshness check, enable image scanning and alert on configured size/recursion limits. Its file limit matches the 8 MiB gate and its aggregate scan limit is 32 MiB. Release requires exit zero and precisely the clean verdict without warnings or errors. A clean result is not proof of safety. Bitdefender may remain a host layer; its automated per-file verdict has not been verified. No target scanner has been installed or validated. Protect the managed executable and database filesystem from the agent, run a current scanner with vendor-supported definitions, and confirm both real clean and refusal behavior on the intended platform before activation.

## Integration and policy gates

- Introduce a supported pre-consumption Hermes handoff. Test it first on URL-based image downloads, then inventory and explicitly migrate other Hermes-managed files (video, messaging attachments and binary tool output). Uncovered paths must be identified and must not be advertised as protected. Add per-type size limits before expanding coverage.
- A general-purpose shell with unrestricted network access is not covered. A future shell rollout would need enforced network isolation and a dedicated download path through quarantine. Checking command names or watching output folders cannot guarantee coverage. Gate existing non-shell inputs that need processing separately from any shell decision.
- Verify one clean, rejected, timeout, and scanner-unavailable case in the actual runtime before any decoding, preview, forwarding, or final file placement. Test with benign fixtures and synthetic verdicts. Confirm both macOS and Linux support independently.
- Any preapproved device exception stays off until the actual connected destination can be restricted and unapproved redirects refused without relaxing existing network controls. Approval is separate from file screening.

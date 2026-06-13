# Media capability spike

**Question this answers:** can the Chromium engine (the one WebView2 embeds)
on a real Windows gaming machine deliver the headline feature — high-quality,
low-latency screen share with **system/game audio capture**, **hardware
encoding**, sender-side **codec/bitrate/res/fps control**, and reliable
**latency/quality telemetry** — without us reimplementing any of it?

The answer decides the open fork in `ARCHITECTURE.md` §2:

- **PASS** → lightweight path: WebView2's built-in WebRTC + `getDisplayMedia`.
- **FAIL** → native path: native `libwebrtc` + Windows.Graphics.Capture +
  WASAPI loopback in the Rust core.

## Why test in Microsoft Edge

Edge and WebView2 share the **same Chromium engine**, so Edge answers the
*capability* question with zero toolchain. (A second, separate question —
whether Tauri's wrapper grants media permissions correctly — is a known,
solvable config item we handle when building the real client, not here.)

## How to run (≈3 minutes)

1. On your Windows gaming PC, open `index.html` in **Microsoft Edge**
   (double-click the file, or drag it into an Edge window).
2. Click **"Share screen + system audio"**. In the picker choose **Entire
   screen** and **tick "Share system audio"**.
3. Play a game or music. Confirm the **system-audio level meter** moves.
4. Pick a **codec** (try `H264` first, then `VP9` / `AV1` if listed), set
   bitrate/fps, click **"Start loopback stream"**.
5. Watch the **Verdict** box and the **getStats() telemetry** table.

## What to send back

Copy these so we can lock the decision:

- The four **Verdict** check marks (system audio / codec / hardware encoder /
  telemetry).
- The **telemetry table** values — especially `encoderImplementation`,
  `powerEfficientEncoder`, `bitrate`, `framesPerSecond`, and `RTT`.
- Try it once with **H264** and once with **VP9** (and **AV1** if your GPU
  lists it) and note whether `encoderImplementation` looks like a hardware
  encoder (e.g. mentions `MediaFoundation` / `NVENC` / `External`) versus
  software (`libvpx`, `OpenH264`, `libaom`).
- Anything that failed or surprised you.

> Note on `encoderImplementation`: at low resolution/bitrate Chromium may pick a
> software encoder even when hardware is available. Test at a realistic
> broadcast setting (e.g. 1080p, 60fps, 15–25 Mbps) to see the hardware path.

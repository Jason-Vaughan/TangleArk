# TangleArk v0.1.2 UI frames

These screenshots were captured from the real TangleArk v0.1.2 interface on
Monad at commit `d26eadc4c0f387ddd6966578bdefcda5ddbcb6eb`. The final release
candidate, `ba81fedaccce7d014898c3f74b568775c2cb5e55`, changes only release
workflows and their regression test; it does not change the rendered UI.

The set contains 11 honest 1440×810 PNG frames for storyboard steps 02–06 and
09. `02-before.png` is intentionally absent because it calls for browser chrome
before navigation, which headless page capture cannot represent. No placeholder
was fabricated. Reused frames are byte-identical and declared in
`manifest.json`.

Every frame received a second visual review for passwords, access codes,
tokens, cookies, CSRF values, filesystem paths, IP addresses, and device or
Wi-Fi names. No sensitive data was found. This is a partial video-frame
deliverable, not proof that all 20 storyboard frames are complete.

The canonical checksum and capture details are in `manifest.json`.

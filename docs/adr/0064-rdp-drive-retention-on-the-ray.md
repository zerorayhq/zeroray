# ADR-0064: RDP drive retention on the ray

- **Status:** proposed
- **Date:** 2026-12-02
- **Workstream:** WS5, WS6
- **Issue:** #70

## Context

FR-ACC-05 lets an application allow file transfer for RDP sessions. ADR-0029 and ADR-0035 put one drive per
grant below `drive/` in the ray state volume (`<drive root>/<jti>`), which guacd exposes to the target as a
redirected drive. The specification says nothing about how long these directories and the files the user
transferred stay on the ray. Until now they stayed forever: uploads accumulated on the state volume, outside
any retention rule an operator could see, and a file uploaded in one session stayed readable on the ray long
after the grant had expired. The drive root also did not follow `state_dir`, so a ray with a non-default
state directory wrote its drives outside its state volume.

## Decision

1. **The drive lives as long as its session.** When a remote session that used a drive ends, for any reason
   (user disconnect, target disconnect, revocation, expiry, error), the ray removes `<drive root>/<jti>` with
   everything in it. The drive is a transfer channel, not storage; nothing in it is kept after the session.
2. **Shared drives are removed by the last session.** Several streams carrying the same grant use the same
   directory. The gateway counts running sessions per drive directory and removes it when the count reaches
   zero.
3. **Start sweep.** Remote sessions never survive a ray restart. At start, before the ray accepts streams, it
   removes every entry below the drive root, so a crash or a kill during a session leaves nothing behind for
   longer than until the next start. A removal that fails at session end is logged and caught by the next
   sweep.
4. **Safe removal.** Only a direct child of the drive root is removed. A symbolic link below the root is removed
   as a link and never followed, and a drive root that is a symbolic link or not a directory is neither used
   (ADR-0029, section 8.4) nor swept.
5. **The drive root follows `state_dir`.** The ray sets the drive root to `<state_dir>/drive`, so drives always
   live on the state volume; the gateway default `/var/lib/zeroray/ray/drive` matches the default `state_dir`.

## Consequences

- A user who wants to keep a file must copy it to the target or download it during the session; reconnecting
  later with a new grant starts with an empty drive. The user documentation of file transfer should say so.
- Files on the ray are bounded by the running sessions, which keeps the state volume small and limits what a
  compromised ray host exposes after a session.
- guacd and the ray run as the same user in the ray image (ADR-0035), so the ray can remove what guacd wrote.
  A deployment that runs guacd as another user would need group write access on the drive root.
- Revisit if a later version adds persistent per-user transfer storage; that would be a separate, documented
  store, not the session drive.

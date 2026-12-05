# Zurvan Logo

The mark is a geometric **Z** for **Zurvan** (the ancient Persian concept of infinite time and space), fused with the architecture of a zero-latency encrypted proxy core:

- **Split Orbital Ring (two arcs):** Represents Zurvan's infinite time cycle and the bidirectional proxy tunnel — upper sapphire (`#2B59FF`) for uplink ingress, lower cyan-teal (`#14C8BC`) for downlink egress.
- **Geometric `Z` Rails & Diagonal Beam:** Top and bottom capsule rails linked by a luminous pearl-cream (`#F7F8F0`) diagonal tunnel beam cutting across the center — forming both an unmistakable **Z** and an hourglass nexus.
- **Floating Core Prism:** A crimson-coral (`#E64638`) diamond standing at the exact center nexus (elevated in front of the Z in 3D space), symbolizing the memory-safe Rust proxy core.

The procedural dark background (`tools/background.mjs`) extends the mark's own motif: concentric celestial orbital rings and 5-degree astrolabe dial ticks radiating from the center, crossed by subtle diagonal relay traces, a faint crimson ember at the core, a studio vignette, and fine film grain on obsidian (`#0B0D12`).

`overview.png` previews the 2D, 3D front, 3D angled, and lockup variants side by side.

## Files

```text
svg/                                         vector marks (color and white, transparent and on obsidian)
png/
  backgrounds/                               standalone procedural square (2048) & wide banner (2400x1000)
  2d/  color/  transparent/ | background/    flat mark: 2048 1024 512 256 128 64 32 + lockups (2400, 1200)
       white/  transparent/ | background/
  3d/  color/  transparent/ | background/    Three.js PBR 3D mark: 2048 1024 512 256 (front & -angled) + lockups
       white/  transparent/ | background/
overview.png                                 contact sheet of primary variants
```

## Rebuild from Code

```bash
cd logo/tools
npm install
node build.mjs      # uses Chrome/Chromium (override via CHROME=/path/to/chrome)
node overview.mjs
```

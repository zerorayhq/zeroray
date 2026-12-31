# ZeroRay website

The project website: a static site with no build step, no externally loaded fonts, no cookies, no tracking and no
third-party requests. Open `index.html` in a browser, or serve the directory:

```sh
python3 -m http.server -d website 8000
```

## Layout

| Path | What |
| --- | --- |
| `index.html` | home page: pitch, demo, installer, use case, how it works, features, comparison, pricing, FAQ, contact |
| `security.html` | pre-1.0, not audited, how it was built; architecture, threat model, residual risks, supply chain; how to report a vulnerability |
| `404.html` | not-found page for GitHub Pages (uses root-relative links, so it assumes the site is served at a domain root) |
| `assets/config.js` | site settings: whether prices are shown, the contact address |
| `assets/site.css`, `assets/site.js` | styles and small progressive enhancements (copy button, contact links); every page works without JavaScript |
| `assets/` | brand files copied from `docs/brand/`, the demo as WebM and MP4 (converted from `docs/assets/demo.gif`) |

## Settings

Edit `assets/config.js`:

- `showPrices: false` replaces the prices with "Ask for a quote" and hides the provisional-price notice.
- `contactEmail: "..."` turns every "Talk to us" button into a prefilled e-mail. While it is empty, those
  buttons point to GitHub Discussions.

## Content rules

- Original text and graphics only. Never name or compare against another vendor's product, and never write
  copy aimed at another vendor's customers; comparisons use generic categories (VPN, reverse proxy,
  remote-desktop gateway). The one exception is crediting Apache Guacamole as a component ZeroRay uses.
- No social-media links or share buttons.
- No invented customers, testimonials, numbers or certifications. No compliance claims: NIS2 and DORA appear
  only as "helps you meet access-control and logging duties".
- The home page says that ZeroRay is pre-1.0 and not independently audited. That it was built by AI coding agents is
  stated once, on the security page and in the FAQ, not as a headline (owner, 10 December).
- Do not promise features that are not built; check the specification and the open issues first.
- Prices are provisional until the maintainer approves them.

## Translations

English lives at the root. A translation goes into its own directory with the same file names (`de/index.html`,
`cs/index.html`, ...), with `lang` set on `<html>`, asset paths prefixed with `../`, and matching
`<link rel="alternate" hreflang="...">` tags added to every language version.

## Regenerating the demo video

```sh
ffmpeg -i docs/assets/demo.gif -movflags +faststart -pix_fmt yuv420p -c:v libx264 -crf 26 -preset slow website/assets/demo.mp4
ffmpeg -i docs/assets/demo.gif -c:v libvpx-vp9 -b:v 0 -crf 36 website/assets/demo.webm
ffmpeg -i docs/assets/demo.gif -vf "select=eq(n\,0)" -frames:v 1 -q:v 4 website/assets/demo-poster.jpg
```

## Deployment

`.github/workflows/website.yml` publishes this directory to GitHub Pages. It runs only when started by hand
from the Actions tab, so nothing goes public by merging. Before the first run a maintainer enables Pages with
"GitHub Actions" as the source and, for a custom domain, adds a `CNAME` file here and the DNS record.

## Look

Warm stone paper (`#e7e4df`), black ink (`#171513`), one brick red (`#c8371e`, `#a32c17` for text links) and white panels,
with a dark theme on the same night colour. Sections are separated by rules and some sit on solid ink or brick fields;
lists are ruled tables rather than cards. No gradients, glows, pill badges or tracked capitals. The typeface is
Schibsted Grotesk, self-hosted in `assets/fonts/` under the SIL Open Font License (`assets/fonts/OFL.txt`).
The hero picture (Fig. 1) is inline SVG coloured through CSS variables so it follows the theme.


# Kotidam brand assets

| File | Use |
|---|---|
| `kotidam-banner.png` / `.svg` | Wide banner with the tagline, for the top of the README |
| `kotidam-social.png` / `.svg` | 1280 × 640 image for link previews |
| `kotidam-light.svg` | Shield and wordmark for light backgrounds |
| `kotidam-dark.svg` | Shield and wordmark for dark backgrounds |
| `kotidam-logo.svg` | The shield alone, on a transparent background |
| `kotidam-icon.svg` / `.png` | Square icon on the navy background |
| `favicon.svg` | Simplified 32 × 32 icon for browser tabs |

## Colours

| | Light backgrounds | Dark backgrounds |
|---|---|---|
| Teal | `#087D6D` | `#56E4C1` |
| Blue | `#2167B8` | `#3786DF` |
| Text | `#081521` | `#F4F8FF` |

Navy background: `#081521`.

## Where the app uses them

- `src/kotidam/web/ui/favicon.svg` is a copy of `favicon.svg`. A test fails if the two differ, so change the file here and copy it across.
- The shield and wordmark in the app's top bar are the same shapes, written into `src/kotidam/web/ui/index.html` so that their colours follow the light or dark theme.
- The theme colours in `src/kotidam/web/ui/app.css` are taken from the table above.

## Using the name and logo

These files are in the repository under its Apache-2.0 licence. That licence does not grant permission to use the project's name or marks, except as needed to describe where the work comes from (section 6 of the licence). Please use the name and logo to refer to Kotidam, and not in a way that suggests your own product or service is Kotidam or is endorsed by it.

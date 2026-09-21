# Design system

[← README](../README.md) · [Demo guide](DEMO.md) · [Architecture](ARCHITECTURE.md) · [Technical report](REPORT.md)

One palette, defined once in [`ml/palette.py`](../ml/palette.py), consumed by
the Streamlit app (Plotly), the report charts (matplotlib) and the Chrome
extension. A "malicious" red is the same red in all three.

> **Replaces the previous dark glassmorphism system.** That system was designed
> for a React dashboard that no longer exists, and it had two problems beyond
> being orphaned: neon magenta on near-black failed contrast for small text, and
> the verdict colours were the only thing distinguishing safe from malicious,
> which fails for red–green colour blindness — roughly 1 in 12 men.

---

## Categorical palette

Assigned in fixed order, never cycled. A series keeps its colour when a filter
changes the series count.

| Slot | Hue | Hex | Used for |
|---|---|---|---|
| 1 | blue | `#2a78d6` | Primary series, precision, grouped split |
| 2 | orange | `#eb6834` | Secondary series, recall, random split |
| 3 | aqua | `#1baf7a` | Tertiary series, F1, benign class |
| 4–8 | yellow / magenta / green / violet / red | `#eda100` `#e87ba4` `#008300` `#4a3aa7` `#e34948` | Reserved |

The first three slots are validated for colour-vision deficiency at **all-pairs**
separation (worst pair ΔE 9.2 deutan, 27.6 normal — both clear of the ≥8 and ≥15
floors). Charts that put every series on one plane stop at three and fold the
rest into "Other".

Verified with the palette validator rather than by eye:

```
[PASS] Lightness band    all 3 inside L 0.43–0.77
[PASS] Chroma floor      all 3 >= 0.1
[PASS] CVD separation    worst adjacent ΔE 9.2 (deutan)
[PASS] Normal-vision     worst adjacent ΔE 27.6
[WARN] Contrast          #1baf7a at 2.74:1 — relief required
```

The contrast warning is honoured with visible direct labels on every aqua mark,
never dismissed.

---

## Status colours

Reserved for verdicts. **Never reused as a series colour**, and never the only
signal — each ships with an icon *and* a word.

| Verdict | Hex | Icon | Label | Band |
|---|---|---|---|---|
| Safe | `#0ca30c` | ✅ | `SAFE` | 0–35 |
| Suspicious | `#fab219` | ⚠️ | `SUSPICIOUS` | 36–65 |
| Malicious | `#d03b3b` | 🚨 | `MALICIOUS` | 66–100 |

On a light surface, `#fab219` sits below 3:1 by design; the icon-plus-label
pairing is the mitigation. Telling someone their bank is a phishing site using
only a shade of orange is not acceptable.

---

## Sequential ramp

One hue, light → dark, for magnitude (confusion-matrix cells, heatmaps):
`#cde2fb` → `#0d366b`. Never a rainbow. Cell ink flips to white past the
midpoint so the number stays readable on the dark end.

---

## Chrome and ink

| Role | Light | Dark |
|---|---|---|
| Chart surface | `#fcfcfb` | `#1a1a19` |
| Primary ink | `#0b0b0b` | `#ffffff` |
| Secondary ink | `#52514e` | `#c3c2b7` |
| Muted (axis labels) | `#898781` | `#898781` |
| Gridline | `#e1e0d9` | `#2c2c2a` |
| Baseline / axis | `#c3c2b7` | `#383835` |

**Text wears text tokens, never the series colour.** A coloured mark beside a
label carries the identity; the label itself stays in ink.

---

## Chart rules

- **One y-axis, always.** No dual-axis charts. Two measures of different scale
  get two charts or a common index.
- **Thin marks, recessive chrome.** Gridlines are hairlines; axes are not the
  subject.
- **2px surface-coloured gap** between adjacent bars and stacked segments.
- **Selective direct labels**, not a number on every point.
- **Legend whenever there are ≥2 series**; a single series is named by the title.
- **Annotations sit clear of the marks.** The split-comparison deltas originally
  rendered inside the bars, on saturated fill, and were unreadable.

### Why report charts are rendered light-only

GitHub does not invert images for dark-theme readers. A chart drawn for a dark
page becomes unreadable for half the audience; a light card reads acceptably on
either. The Streamlit app, which controls its own surface, has both modes
available from the same ramps.

---

## Typography

System sans throughout: `system-ui, -apple-system, "Segoe UI", sans-serif`. No
display or serif face. `tabular-nums` only where figures must align vertically
(table columns, axis ticks) — proportional figures elsewhere, including hero
numbers.

---

## Streamlit specifics

[`.streamlit/config.toml`](../.streamlit/config.toml) mirrors the palette so the
framework chrome matches the charts:

```toml
[theme]
base = "light"
primaryColor = "#2a78d6"
backgroundColor = "#fcfcfb"
secondaryBackgroundColor = "#f2f1ed"
textColor = "#0b0b0b"
```

Shared components live in [`app/ui.py`](../app/ui.py): the verdict card, the
risk gauge, the score-contribution chart, reason lists and source pills. Views
import them rather than re-styling, so a change lands everywhere at once.

---

## Extension

The popup keeps its dark Tailwind build — it renders over web pages where a
bright panel is jarring, and it is a 380px surface with a different job from a
dashboard. It uses the same status colours and the same icon-plus-label rule.

One change worth noting: reason strings are rendered with `textContent`, not
`innerHTML`. They originate from the server and the popup runs with extension
privileges.

---

## Related

- [`ml/palette.py`](../ml/palette.py) — the implementation
- [DEMO.md](DEMO.md) — the app these rules produce
- [ARCHITECTURE.md](ARCHITECTURE.md) — system design

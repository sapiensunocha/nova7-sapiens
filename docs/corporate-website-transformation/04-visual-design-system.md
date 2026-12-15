# 04 — Visual Design System

**Date:** 2026-12-15

## Background strategy (implemented)

| Section type | Background | Usage |
|-------------|-----------|-------|
| Corporate hero | Deep Navy + photographic overlay | Hero only |
| Editorial (light) | #F7F8FA (corp-off) | Discover, Insights, Resources |
| Editorial (warm) | #F4F2EE (corp-warm) | Technology Ecosystem |
| Pure white | #FFFFFF | Industries, Science, Product pages |
| Dark (technology) | #060D1A (corp-navy) | NOVA7 showcase, Enterprise CTA, Footer |

**Ratio achieved:** approximately 65% light / 35% dark ✓

## Colour tokens — enterprise additions to tailwind.config.js

```
corp-navy:     #060D1A   (same as nova7-navy)
corp-navy-800: #0D1A30   (lighter navy)
corp-navy-700: #122040   (lighter still)
corp-gold:     #F5C842   (same as nova7-gold)
corp-gold-700: #C89E10   (darker gold for text)
corp-teal:     #00E6B4   (same as nova7-teal)
corp-blue:     #3A7BD5   (same as nova7-blue)
corp-blue-700: #2560B4   (darker blue for text)
corp-white:    #FFFFFF
corp-off:      #F7F8FA   editorial light grey
corp-warm:     #F4F2EE   warm editorial
corp-stone:    #EFEDE8   stone/warm grey
corp-muted:    #6B7280   muted text
corp-border:   #E5E7EB   borders
corp-text:     #111827   primary text
corp-sub:      #374151   secondary text
```

## Typography scale

```
display:   clamp(3rem, 6vw, 5rem)     — Hero headline
h1:        clamp(2rem, 3.5vw, 3rem)   — Section headlines
h2:        clamp(1.5rem, 2.5vw, 2.25rem) — Sub-headlines
h3:        clamp(1.125rem, 2vw, 1.5rem)  — Card headlines
body:      16–18px
nav:       14–15px
label:     11–12px uppercase
```

## Container widths

```
max-w-editorial: 90rem (1440px)   — primary content container
max-w-wide:      86rem (1376px)
max-w-content:   72rem (1152px)
max-w-reading:   52rem (832px)    — text-only sections
Full bleed:      100vw             — hero backgrounds
```

## Imagery

All Unsplash images used under the Unsplash License (free commercial use).

| Section | Source | Purpose |
|---------|--------|---------|
| Hero | Unsplash (mining/geology) | Atmospheric hero background |
| Industry panels | Unsplash (industry-specific) | Tab illustrations |
| NOVA7 showcase | /deck-assets/img_01.png | Product screenshot |
| Discover panels | /deck-assets/img_01-03 | Product/framework/corporate |
| Science section | Unsplash (aerial/satellite) | Research/responsibility |
| Insights | Unsplash (geology/mining) | Article thumbnails |

**Required:** Replace Unsplash images with owned/licensed photography in Phase 4.

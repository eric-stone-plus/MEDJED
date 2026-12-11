# MEDJED mark

`medjed-mark.png` is the MEDJED mark: the Egyptian god Medjed, a veiled figure
with white eyes and a gold scalloped hem. It was generated with Gemini (source
image dated 2026-12-11) and extracted from the generated JPEG: the paper
background was flood-filled to transparency, the antialiased edge was
de-fringed against the background colour, and the result was cropped with a
small margin.

`logo/medjed-mark.svg` is the vector version, traced from the 682x1024 PNG.
The black, gold and white regions were segmented by colour, their contours
were extracted and simplified, and each region is a filled path. A raster
comparison against the PNG gives a silhouette IoU of 0.988 and a mean absolute
pixel difference of 1.6/255 at 682x1024. The SVG has no external references
and no embedded raster data.

`logo/medjed-mark-white.svg` and `logo/medjed-mark-white.png` are the white
variant for dark backgrounds: the body and feet are `#f1eee8`, the eyes keep
their white fill with a dark rim, and the hem is `#d4b678`. The PNG is a
transparent 682x1024 render of the white SVG.

The README and the project page select the dark figure on light backgrounds
and the white figure on dark backgrounds with `<picture>` and
`prefers-color-scheme`. `web/medjed-mark.svg` and `web/medjed-mark-white.svg`
are the page copies. `web/favicon.svg` is the transparent light-mode icon (dark
figure) and `web/favicon-dark.svg` is the transparent dark-mode icon (white
figure with dark-rimmed eyes); the page links the dark file with
`media="(prefers-color-scheme: dark)"`. The figure sits directly on the tab
bar with no tile, like other transparent favicons.

The earlier vector glyph (`medjed-icon.svg`) and the glyph-and-text lockup
(`medjed-wordmark.svg`) were removed on 2026-12-11; the Medjed mark is the only
logo asset.

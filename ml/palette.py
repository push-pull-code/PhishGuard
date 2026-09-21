"""One palette, shared by the report charts (matplotlib) and the demo (Plotly).

Categorical slots are assigned in fixed order and never cycled, so a series
keeps its colour between the README charts and the live Streamlit app. The
first three slots are validated for colour-vision deficiency at all-pairs
separation, which is why charts that put every series on one plane (scatter,
small multiples) stop at three and fold the rest into "Other".

Status colours are reserved for verdicts (safe / suspicious / malicious) and
never reused as a series colour, and they always ship beside an icon or a text
label so the verdict never depends on hue alone.
"""

# Categorical series, in assignment order.
SERIES = ["#2a78d6", "#eb6834", "#1baf7a", "#eda100", "#e87ba4",
          "#008300", "#4a3aa7", "#e34948"]

# Verdict colours. Fixed, never themed, never used for a data series.
STATUS = {
    "safe": "#0ca30c",
    "good": "#0ca30c",
    "suspicious": "#fab219",
    "warning": "#fab219",
    "serious": "#ec835a",
    "malicious": "#d03b3b",
    "critical": "#d03b3b",
}

# Single-hue ramp for magnitude (confusion matrices, heatmaps).
SEQUENTIAL = ["#cde2fb", "#b7d3f6", "#9ec5f4", "#86b6ef", "#6da7ec", "#5598e7",
              "#3987e5", "#2a78d6", "#256abf", "#1c5cab", "#184f95", "#104281",
              "#0d366b"]

# Chart chrome.
SURFACE = "#fcfcfb"
PAGE = "#f9f9f7"
INK = "#0b0b0b"
INK_SECONDARY = "#52514e"
INK_MUTED = "#898781"
GRID = "#e1e0d9"
BASELINE = "#c3c2b7"

FONT_STACK = ["Segoe UI", "DejaVu Sans", "Arial", "sans-serif"]


def apply_matplotlib_style() -> None:
    """Recessive grid, no top/right spines, consistent ink."""
    import matplotlib as mpl

    mpl.rcParams.update({
        "figure.facecolor": SURFACE,
        "axes.facecolor": SURFACE,
        "savefig.facecolor": SURFACE,
        "font.family": "sans-serif",
        "font.sans-serif": FONT_STACK,
        "text.color": INK,
        "axes.labelcolor": INK_SECONDARY,
        "axes.edgecolor": BASELINE,
        "axes.titlecolor": INK,
        "axes.titlesize": 13,
        "axes.titleweight": "600",
        "axes.titlelocation": "left",
        "axes.titlepad": 12,
        "axes.labelsize": 10,
        "axes.spines.top": False,
        "axes.spines.right": False,
        "axes.grid": True,
        "axes.axisbelow": True,
        "grid.color": GRID,
        "grid.linewidth": 0.8,
        "xtick.color": INK_MUTED,
        "ytick.color": INK_MUTED,
        "xtick.labelsize": 9,
        "ytick.labelsize": 9,
        "legend.frameon": False,
        "legend.fontsize": 9,
        "figure.dpi": 130,
        "savefig.dpi": 130,
        "savefig.bbox": "tight",
    })


def plotly_layout(title: str = "", height: int = 360) -> dict:
    """Matching Plotly layout for the Streamlit demo."""
    return {
        "title": {"text": title, "x": 0, "xanchor": "left",
                  "font": {"size": 15, "color": INK}},
        "height": height,
        "paper_bgcolor": SURFACE,
        "plot_bgcolor": SURFACE,
        "font": {"family": ", ".join(FONT_STACK), "color": INK_SECONDARY, "size": 12},
        "margin": {"l": 56, "r": 24, "t": 48 if title else 20, "b": 44},
        "xaxis": {"gridcolor": GRID, "linecolor": BASELINE, "zeroline": False,
                  "tickfont": {"color": INK_MUTED}},
        "yaxis": {"gridcolor": GRID, "linecolor": BASELINE, "zeroline": False,
                  "tickfont": {"color": INK_MUTED}},
        "legend": {"orientation": "h", "yanchor": "bottom", "y": 1.0,
                   "xanchor": "left", "x": 0, "bgcolor": "rgba(0,0,0,0)"},
        "hoverlabel": {"bgcolor": SURFACE, "bordercolor": BASELINE,
                       "font": {"color": INK}},
    }

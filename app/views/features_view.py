"""Feature explorer: compute all 135 features live and compare two URLs.

This view exists because "135 features" is an abstraction until you can see
them. Putting a phishing URL beside a legitimate one and diffing the vectors
shows which dimensions actually carry the signal -- and shows that the model is
reading properties of the URL rather than an artefact of the corpus it came
from.
"""

from __future__ import annotations

import os
import sys

# Views must be importable standalone, not only via `streamlit run
# app/streamlit_app.py`. Streamlit executes a page as a script rather than as a
# package module, so nothing sets up the import path for us -- and the test
# harness (`streamlit.testing.v1.AppTest`) runs each view on its own.
_APP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.dirname(_APP), _APP, os.path.join(os.path.dirname(_APP), "backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from engine import extract_features_for
from ml.palette import GRID, INK_SECONDARY, SERIES, STATUS, SURFACE, plotly_layout
from streamlit_app import get_engine

engine = get_engine()

st.title("Feature explorer")
st.caption(
    "Every feature is computed from the URL string alone -- no page fetch, no "
    "network call. That constraint is the whole point: the verdict has to exist "
    "before the browser is allowed to load the page."
)

# Feature groups, in the order the extractor emits them.
GROUPS = {
    "URL shape": lambda n: n.startswith("url_"),
    "Punctuation census": lambda n: n.startswith("count_") and n != "count_http_in_body",
    "Host": lambda n: n.startswith("host_"),
    "Domain / subdomain / TLD": lambda n: n.startswith(("reg_", "sld_", "subdomain_", "tld_", "has_valid")),
    "Path": lambda n: n.startswith("path_"),
    "Query & fragment": lambda n: n.startswith(("query_", "fragment_")),
    "Structural": lambda n: n in {"num_slashes_after_scheme",
                                  "num_subdirectories", "has_redirect_param",
                                  "is_shortener", "num_percent_encodings",
                                  "has_hex_escapes", "count_www_occurrences",
                                  "count_com_occurrences", "count_http_in_body"},
    "Keywords": lambda n: n.startswith("kw_"),
    "Brand impersonation": lambda n: n.startswith("brand_"),
}


def group_of(name: str) -> str:
    for group, predicate in GROUPS.items():
        if predicate(name):
            return group
    return "Other"


left, right = st.columns(2)
with left:
    url_a = st.text_input(
        "URL A (suspicious)",
        value="http://paypal.com.account-verify.secure-login.cf/webscr?cmd=_login&id=8823")
with right:
    url_b = st.text_input("URL B (legitimate)", value="https://www.paypal.com/signin")

if not url_a.strip():
    st.stop()

features_a = extract_features_for(url_a)
features_b = extract_features_for(url_b) if url_b.strip() else None

frame = pd.DataFrame({
    "feature": list(features_a.keys()),
    "group": [group_of(n) for n in features_a],
    "URL A": [float(v) for v in features_a.values()],
})
if features_b:
    frame["URL B"] = [float(features_b.get(n, 0)) for n in features_a]
    frame["difference"] = frame["URL A"] - frame["URL B"]

st.markdown(
    f"**{len(frame)} features extracted.** "
    f"{int((frame['URL A'] != 0).sum())} are non-zero for URL A"
    + (f", {int((frame['URL B'] != 0).sum())} for URL B." if features_b else ".")
)

tab_diff, tab_groups, tab_all = st.tabs(
    ["Biggest differences", "By group", "All 135 features"])

# --------------------------------------------------------------------------- #

with tab_diff:
    if not features_b:
        st.info("Enter a second URL to compare.")
    else:
        # Rank by relative difference so a 3-point swing in subdomain_depth is
        # not buried under a 40-character swing in url_length.
        scale = frame[["URL A", "URL B"]].abs().max(axis=1).replace(0, 1)
        frame["relative"] = (frame["difference"] / scale).abs()
        top = frame[frame["difference"] != 0].nlargest(18, "relative").iloc[::-1]

        if top.empty:
            st.info("These two URLs produce identical feature vectors.")
        else:
            figure = go.Figure()
            figure.add_bar(y=top["feature"], x=top["URL A"], orientation="h",
                           name="URL A (suspicious)", marker={
                               "color": STATUS["malicious"],
                               "line": {"color": SURFACE, "width": 2}},
                           hovertemplate="%{y}: %{x}<extra>URL A</extra>")
            figure.add_bar(y=top["feature"], x=-top["URL B"], orientation="h",
                           name="URL B (legitimate)", marker={
                               "color": STATUS["safe"],
                               "line": {"color": SURFACE, "width": 2}},
                           hovertemplate="%{y}: %{customdata}<extra>URL B</extra>",
                           customdata=top["URL B"])
            layout = plotly_layout("Feature values, URL A vs URL B", height=620)
            layout["xaxis"]["title"] = "← URL B          value          URL A →"
            figure.update_layout(**layout)
            figure.update_layout(barmode="relative",
                                 margin={"l": 210, "r": 30, "t": 52, "b": 46})
            st.plotly_chart(figure, use_container_width=True, key="diff")
            st.caption(
                "A diverging layout, not two stacked bars: the question is which "
                "side each feature leans to, and mirroring around zero answers it "
                "at a glance."
            )

# --------------------------------------------------------------------------- #

with tab_groups:
    summary = (frame.assign(active=frame["URL A"] != 0)
               .groupby("group")
               .agg(features=("feature", "count"), non_zero=("active", "sum"))
               .reset_index()
               .sort_values("features", ascending=True))

    figure = go.Figure()
    figure.add_bar(y=summary["group"], x=summary["features"], orientation="h",
                   name="Features in group", marker={
                       "color": GRID, "line": {"color": SURFACE, "width": 2}},
                   hovertemplate="%{y}: %{x} features<extra></extra>")
    figure.add_bar(y=summary["group"], x=summary["non_zero"], orientation="h",
                   name="Non-zero for URL A", marker={
                       "color": SERIES[0], "line": {"color": SURFACE, "width": 2}},
                   hovertemplate="%{y}: %{x} active<extra></extra>")
    layout = plotly_layout("Feature groups", height=400)
    layout["xaxis"]["title"] = "Number of features"
    figure.update_layout(**layout)
    figure.update_layout(barmode="overlay", margin={"l": 190, "r": 30, "t": 52, "b": 46})
    st.plotly_chart(figure, use_container_width=True, key="groups")

    selected = st.selectbox("Inspect a group", list(GROUPS.keys()))
    subset = frame[frame["group"] == selected].drop(columns=["group"])
    st.dataframe(subset, use_container_width=True, hide_index=True)

# --------------------------------------------------------------------------- #

with tab_all:
    only_active = st.checkbox("Only show non-zero features", value=True)
    view = frame[frame["URL A"] != 0] if only_active else frame
    st.dataframe(
        view.drop(columns=[c for c in ("relative",) if c in view.columns]),
        use_container_width=True, hide_index=True, height=560,
    )
    st.download_button(
        "Download feature vector (CSV)",
        frame.to_csv(index=False).encode(),
        file_name="phishguard_features.csv",
        mime="text/csv",
    )

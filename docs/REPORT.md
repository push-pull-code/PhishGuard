# PhishGuard — technical report

This report documents the historical `2b2b6b0` model and benchmark.
See [Architecture](ARCHITECTURE.md) for current request behavior and
[Data and models](DATA_AND_MODELS.md) for the current training protocol.

[← README](../README.md) · [Architecture](ARCHITECTURE.md) · [Feature reference](FEATURES.md) · [Demo guide](DEMO.md) · [Requirements](PRD.md) · [Roadmap](ROADMAP.md)

---

## Contents

1. [What this is, and what it claims](#1-what-this-is-and-what-it-claims)
2. [The leak that made the first model meaningless](#2-the-leak-that-made-the-first-model-meaningless)
3. [The corpus was lying](#3-the-corpus-was-lying)
4. [Measuring it properly](#4-measuring-it-properly)
5. [Where the 96.7% went](#5-where-the-967-went)
6. [Choosing an operating point](#6-choosing-an-operating-point)
7. [What the model actually learned](#7-what-the-model-actually-learned)
8. [The holdout, where it still fails](#8-the-holdout-where-it-still-fails)
9. [The system around the model](#9-the-system-around-the-model)
10. [Performance](#10-performance)
11. [Threats to validity](#11-threats-to-validity)
12. [What I would do next](#12-what-i-would-do-next)

---

## 1. What this is, and what it claims

PhishGuard classifies a URL as safe, suspicious or malicious **before the
browser fetches it**. No page content, no screenshots, no following redirects —
only the URL string, plus whatever can be learned about its domain over the
network inside a few hundred milliseconds.

That constraint is the whole design. It rules out the features that make
phishing detection easy (form fields, page text, TLS certificate details,
visual similarity) and leaves a harder problem: decide from a string.

The headline numbers, on a split where **no registered domain appears in both
halves**:

| | Precision | Recall | F1 | ROC AUC | FPR |
|---|---|---|---|---|---|
| Ensemble @ 0.60 (shipped) | **0.853** | 0.738 | **0.791** | 0.963 | **0.030** |
| Ensemble @ 0.50 (default) | 0.781 | 0.791 | 0.786 | 0.963 | 0.052 |

482,735 URLs · 255,835 distinct registered domains · 135 lexical features ·
XGBoost + Random Forest + SVM, soft-voted 5:2:1.

**This project previously reported 96.7% precision and 96.7% F1.** That number
is still in the repository, at [`ml/model_report.json`](../ml/model_report.json),
and it was an honest measurement of a real model. Sections 2 through 5 are the
account of why it did not mean what it appeared to mean. It is the most useful
thing here, and it is why the report leads with it rather than burying it.

---

## 2. The leak that made the first model meaningless

The first model scored 95% on held-out data and flagged
`https://www.amazon.in/gp/cart/view.html` as phishing with 0.94 confidence,
while scoring real phishing samples near 0.25.

A model can only be that wrong in that specific a way if it has learned
something real about the *dataset* that is not real about the *world*. There
were three such things. This is the first.

### URLs arrive in two different shapes

ISCX-URL-2016 stores most of its rows bare:

```
br-icloud.com.br
mp3raid.com/music/krizz_kaliko.html
www.garage-pirenne.be/index.php?option=com_content&view=article&id=70
```

URLhaus, PhishTank, OpenPhish and the Tranco-derived rows carry a scheme:

```
http://103.75.190.11:8080/Mozi.m
https://www.wikipedia.org/wiki/Main_Page
```

`urllib.parse.urlparse` handles those two shapes very differently. Given a bare
host it puts the whole string in `path` and leaves `netloc` **empty**:

```python
>>> urlparse("br-icloud.com.br")
ParseResult(scheme='', netloc='', path='br-icloud.com.br', ...)
>>> urlparse("http://br-icloud.com.br")
ParseResult(scheme='http', netloc='br-icloud.com.br', path='', ...)
```

Every feature derived from the host — `domain_length`, `num_dots_in_domain`,
`has_ip_address`, `tld_length`, `num_digits_in_domain` — silently reads **zero**
for the bare rows. No exception, no warning, just a column of zeros.

### Why that is a leak and not a bug

If bare rows were spread evenly across both classes it would cost accuracy and
nothing more. They are not. Storage format tracks the *source file*, and the
source files have very different label distributions. "Host features are all
zero" therefore means "this row came from ISCX", which in turn shifts the class
posterior a long way. The model learned to read the corpus's filing system.

The fix is one function, `canonicalize()`, applied before anything parses
anything, in [`ml/feature_extractor.py`](../ml/feature_extractor.py):

```python
if not _SCHEME_RE.match(url):
    url = "http://" + url
```

It runs at training time and at serving time, from the same module, so the
features a URL gets in production are the features it would have got in
training. That identity is the single most important invariant in the file, and
[`tests/test_feature_extractor.py`](../tests/test_feature_extractor.py) asserts
it directly.

### The same leak, a second time

The Tranco list supplies *domains*, not URLs, so the legitimate class has to
have its paths, schemes and subdomains synthesised. A first version generated
every one as `https://domain/` with no subdomain. That makes `scheme_is_https`
and `path_length` perfect separators against the mostly-`http`, deep-path
malicious corpora — the reported accuracy was measuring the generator.

Two consequences, both still in the code:

- `load_tranco` synthesises a realistic mix: 80% https, 29 path shapes, 10
  query shapes, and a subdomain on 45% of rows. ISCX's benign half was
  collected with `www.` stripped (2.8% of rows) while its phishing half kept it
  (34.2%), so "has a subdomain" reads as *malicious* unless the synthetic rows
  carry subdomains at a realistic rate too.
- **There is no `scheme_is_https` feature at all.** It is the one obvious URL
  property the extractor deliberately does not encode. [FEATURES.md explains
  why](FEATURES.md#why-there-is-no-scheme_is_https-feature); section 5 measures
  what removing it cost.

![What a leaked feature looks like](charts/leakage_demo.png)

---

## 3. The corpus was lying

The second problem is not in the code. It is in the labels.

### 31% of the "phishing" class is not phishing

Checked against the Tranco top 100,000, **36,380 of ISCX's 117,728 malicious
rows — 30.9%** — sit on domains in that list. Inspecting them shows what they
are:

```
www.adidas.com/Eyewear
www.3m.com/ceramics/
www.howstuffworks.com/air-freight.htm
www.wdc.com/en/buy/
www.onlamp.com/pub/a/php/2002/06/13/php.html
groups.yahoo.com/group/ND_Mini_Goats_Dairy/
```

These are ordinary content pages on major brands. Left in, they teach the model
that *an ordinary deep-path URL on a reputable domain is phishing* — and it
learns it well, because the held-out test set carries exactly the same
contamination and rewards the lesson. That is why the first model scored 95%
while flagging Amazon.

`filter_label_noise` in [`ml/train.py`](../ml/train.py) drops them. The filter
is deliberately **asymmetric**: it removes mislabelled positives and leaves
negatives alone. Genuine phishing is occasionally hosted on a compromised
popular domain, so a small number of true positives go with the noise. That
trade is worth making — a detector that flags Amazon is worthless whatever its
confusion matrix says.

It is not a free lunch. The filter introduces a correlation between "lexically
resembles a popular domain" and "benign", and the model will learn that too.
The defence is that the correlation is *real* rather than artefactual: short,
word-like domains on established TLDs genuinely are safer, because they are
expensive and long-held. It is the same kind of signal `tld_is_suspicious`
encodes, pointing the other way. The honest position is that this is a
judgement, not a proof, and quantifying its cost by hand-labelling a sample of
what it removes is on the [roadmap](ROADMAP.md).

### `defacement` is not a lexical category

ISCX ships four classes. Only two of them belong in a classifier that sees
nothing but the string.

A defaced URL is an ordinary page on a real website that someone compromised.
The URL carries no signal about it: 100% of ISCX's defacement rows are deep CMS
paths like `www.example.org/index.php?option=com_content&view=article&id=54`,
averaging 86 characters. Training on them as positives teaches "long URL, deep
path, `www.`, query parameters" = malicious, which is also a precise
description of a great many legitimate pages.

All 96,457 defacement rows are **dropped, not relabelled** — they are not
benign either. Detecting a defaced page needs page content or a reputation
feed, which is what the backend's URLhaus and VirusTotal lookups are for.

### What is left

| Source | Rows kept | Malicious |
|---|---|---|
| ISCX-URL-2016 | 324,960 | 81,348 |
| Tranco Top-1M | 142,576 | 0 |
| URLhaus | 13,791 | 13,791 |
| PhishTank | 1,108 | 1,108 |
| OpenPhish | 300 | 300 |

![Dataset composition](charts/dataset_composition.png)

**Negatives outnumber positives 4:1, on purpose.** Exact 1:1 downsampling — the
obvious choice, and the original one — threw away roughly 400,000 real
legitimate URLs, which are precisely the examples that teach the model what an
ordinary deep path on a real site looks like. 4:1 is also directionally honest
about deployment: in a browser the base rate of phishing is far below 50%. The
imbalance is corrected with class weights inside the estimators rather than by
throwing data away.

---

## 4. Measuring it properly

### Split by registered domain, not at random

A random split puts `evil.tk/login` in train and `evil.tk/verify` in test. The
model memorises `evil.tk` and is then graded on how well it remembers. Phishing
corpora are full of many-URLs-per-host, so this is not a rare accident — it is
the dominant behaviour.

`GroupShuffleSplit` on the registered domain (eTLD+1, via `tldextract`)
guarantees the halves share no domain. The test set is then entirely hosts the
model has never seen, which is the situation the extension is actually in: a
domain registered an hour ago.

Both protocols are reported, because the random split is what published
URL-classification work almost always uses and is therefore the only number
comparable to the literature. The grouped one is the honest one.

![Grouped versus random split](charts/split_comparison.png)

| Ensemble | Precision | Recall | F1 | ROC AUC |
|---|---|---|---|---|
| Random split | 0.866 | 0.866 | 0.866 | 0.984 |
| Grouped split | 0.781 | 0.791 | 0.786 | 0.963 |

**8.5 points of precision and 8 points of F1** separate the two. That gap is
memorisation, and it is the part of a random-split score that does not transfer
to a new domain.

A test asserts the direction of this rather than the magnitude: if the grouped
split ever scores *higher* than the random one, the grouping key has stopped
separating domains and the whole protocol is broken.

### The ensemble, and why these three

![Ensemble members compared](charts/model_comparison.png)

| Member | Precision | Recall | F1 | Role |
|---|---|---|---|---|
| XGBoost | 0.752 | 0.819 | 0.784 | Carries the ensemble |
| Random Forest | 0.834 | 0.681 | 0.750 | Precision brake |
| SVM (Nyström) | 0.782 | 0.515 | 0.621 | Weak, and weighted accordingly |

Soft voting, weights **5:2:1**. The weights were measured, not chosen: at 3:2:1
the ensemble scored *below XGBoost alone*, which is the standard failure mode of
averaging weaker members in at full strength. Under class weighting the forest
and the SVM both trade recall for precision hard, which makes them useful as a
brake on XGBoost and harmful as equal partners.

The SVM is the interesting member. A true RBF `SVC` is O(n²) in samples and does
not finish on 380,000 rows; a plain `LinearSVC` finishes and underfits badly,
because the decision surface is full of threshold effects a hyperplane cannot
express. `Nystroem` approximates the RBF kernel with an explicit 300-dimensional
feature map, recovering most of the non-linearity at linear cost. `LinearSVC`
has no `predict_proba`, so Platt scaling supplies one.

A wrapper, `SubsampledClassifier`, fits it on a stratified 120,000-row subsample:
the Nyström map turns an n × 135 matrix into n × 300 dense float64 — about 850MB
at full training size, tripled by three-fold calibration. Kernel approximation
quality saturates long before that. The tree members still see every row.

### The model has to fit in a repository

The fitted ensemble pickled to **293MB**, over GitHub's 100MB limit and more
than Streamlit Community Cloud will hold. The Random Forest was all of it:
300 unbounded trees, 15.7M nodes. Two levers shrink it, and they are not
equivalent:

| Change | Size | RF precision | RF ROC AUC |
|---|---|---|---|
| 300 trees, unbounded (original) | 293 MB | 0.897 | 0.965 |
| `min_samples_leaf=4` | 165 MB | 0.771 | 0.961 |
| `n_estimators=50` | **49 MB** | 0.885 | 0.962 |

Raising the leaf floor makes every leaf impure, which moves the probabilities
this member reports and costs 13 points of precision — exactly the property it
is in the ensemble to supply. Dropping trees leaves each tree's decision surface
intact and only thins the average over them: **6× smaller for 1.2 points**. The
shipped `model.pkl` is 60MB, a plain git object rather than LFS, so a clone and
a Streamlit Cloud deploy both work without extra tooling.

---

## 5. Where the 96.7% went

[`ml/ablation.py`](../ml/ablation.py) reproduces the original result from the
original code — [`ml/baseline_v1.py`](../ml/baseline_v1.py) is the 36-feature
extractor, frozen at the last commit of the old line — and then changes one
factor at a time until the protocol matches what ships. Hyperparameters are held
identical throughout; only the named factor moves.

![What the 96.7% was measuring](charts/ablation_ladder.png)

| Rung | Precision | Recall | F1 | ROC AUC |
|---|---|---|---|---|
| v1 as published (`model_report.json`) | 0.967 | 0.968 | 0.967 | — |
| v1 reproduced here | 0.952 | 0.947 | 0.949 | 0.991 |
| + grouped split | 0.918 | 0.921 | 0.919 | 0.977 |
| + `defacement` dropped | 0.908 | 0.924 | 0.916 | 0.972 |
| + label-noise filter | 0.924 | 0.927 | 0.925 | 0.980 |
| + deployment base rate (4:1) | 0.845 | 0.898 | 0.870 | 0.983 |
| + current 135-feature extractor | 0.752 | 0.819 | 0.784 | 0.962 |

**The reproduction lands 1.6 points below the published figure.** The residual
is corpus composition: v1 predates URLhaus, OpenPhish and PhishTank being in the
mix, so it is not the identical dataset. Close enough to confirm the original
measurement was sound; not close enough to call it a bit-exact replay.

Three things in that table are worth reading carefully.

**The base rate is the single largest factor**, at −7.9 points — larger than the
split, larger than either label fix. Precision depends on the ratio of positives
to negatives in the test set, so a 1:1 test set will always flatter it. Nothing
about the model changed between those two rows; only the mix it was scored on.
This is why the test suite gates on **false-positive rate and ROC AUC**, which
do not move with the class mix, and treats precision as a soft floor.

**The label-noise filter improves the measured score** (+1.6 points), which is
the opposite of what "removing 31% of your positives" sounds like. Removing
mislabelled positives removes rows the model was being *penalised* for getting
right. That the number goes up is the strongest available evidence the filter
is removing noise rather than signal.

**The last rung is the uncomfortable one.** The current 135-feature extractor
scores *lower* than v1's 36 features on identical rows and an identical split —
7.6 points of precision, and 2 points of ROC AUC. That is not a rounding error,
and it deserves a direct answer rather than a footnote.

### Why the newer feature set scores lower

Fewer, older features beating newer ones by 9 points needs an explanation, and
"the rebuild made it worse" is a perfectly possible one. The alternative is that
v1's extra points come from reading artefacts of how the corpora were assembled
— the exact thing the current extractor was rewritten to stop doing.
[`ml/leak_probe.py`](../ml/leak_probe.py) tests that, on the same rows, the same
split and the same hyperparameters.

There are two candidate channels, and between them they account for the gap.

**Channel one: the scheme.** v1 has `has_https`; the current extractor has no
scheme feature at all. Across the corpus the scheme identifies a row's *source*
far better than its *label*:

| Source | Class | P(https) |
|---|---|---|
| ISCX | legitimate | 0.005 |
| ISCX | malicious | 0.086 |
| Tranco (synthesised) | legitimate | **0.801** |
| URLhaus | malicious | 0.581 |
| OpenPhish | malicious | 0.653 |
| PhishTank | malicious | 0.639 |

`has_https` agrees with "this row came from Tranco" **90.6%** of the time and
with "this row is legitimate" only **40.6%**. The 80% is not an observation about
the web — it is the number `load_tranco` was written to generate. Worse, among
the *real* feeds the correlation inverts: live phishing is on https about 64% of
the time while ISCX's real benign rows almost never are. Adding it back to the
current extractor is worth about 2 points here, and an unknown, possibly
negative amount in a browser.

**Channel two: the storage format** — the section 2 leak, still live in v1
because v1 parses the raw string. The split is stark:

| Source | Class | P(stored bare) |
|---|---|---|
| ISCX | legitimate | **0.917** |
| ISCX | malicious | 0.524 |
| Tranco, URLhaus, OpenPhish, PhishTank | either | 0.000 |

"Stored bare" agrees with "came from ISCX" 87.8% of the time. And note the
second row: even *within* ISCX, 92% of benign rows are bare against 52% of
malicious ones — a 39-point margin that is a fact about how the corpus was
collected, not about phishing. v1's host features read that margin for free.

Running v1's own extractor over **canonicalised** URLs, changing nothing else,
isolates it:

| Configuration | Precision | F1 | ROC AUC |
|---|---|---|---|
| v1, 36 features, raw | 0.845 | 0.870 | 0.983 |
| v1, 36 features, canonicalised | 0.792 | 0.808 | **0.964** |
| current, 135 features | 0.752 | 0.784 | **0.962** |
| current + `has_https` | 0.772 | 0.796 | 0.964 |

Canonicalising costs v1 **5.3 points of precision and 1.9 points of ROC AUC**.
And the line that settles the question: once v1 is denied the storage channel,
its ROC AUC is **0.9638 against the current extractor's 0.9623** — a difference
of 0.0015, which is noise at this sample size. The two feature sets rank URLs
equally well. Everything that looked like a 9-point advantage decomposes into:

- **5.3 points** — the storage-format leak, an artefact of ISCX's collection;
- **~2 points** — `has_https`, which is 90% a Tranco-generator tag;
- **~2 points** — residual, within the range that threshold placement and a
  single split's variance can account for.

So the honest reading of the last ablation rung is not that the rebuild made the
model worse. It is that **the rebuild stopped the model cheating, and the score
fell by the value of the cheat.** A number that survives canonicalisation is
worth more than a higher number that does not, because the browser will never
hand it a bare hostname from a 2016 CSV.

None of this makes the current model *good* — 0.85 precision at the shipped
operating point is a working detector, not a solved problem. It makes the number
mean what it says. The curated holdout in
[section 8](#8-the-holdout-where-it-still-fails) contains no corpus rows at all,
and it is the one measurement here that no corpus artefact can flatter.

---

## 6. Choosing an operating point

0.5 is not a decision. It is the midpoint of a probability that was never
calibrated to be read that way, and on this data it puts the ensemble at a
**5.2% false-positive rate** — over the product's own ceiling — while leaving F1
short of its maximum.

![Threshold sweep](charts/threshold_sweep.png)

The binding requirement is stated once, in `ml/train.py`, as
`MAX_FALSE_POSITIVE_RATE = 0.05`. The reasoning: a blocker that flags a real
bank login gets uninstalled, and an uninstalled blocker has a recall of zero.
False positives cost more than misses, because a miss still has three reputation
feeds and the forensic penalties behind it. Five percent is roughly one wrong
warning per twenty sites, which is about the most an everyday user tolerates.

`select_operating_threshold` takes the constraint first and optimises second:
among the sweep points that clear the ceiling, take the best F1.

| Threshold | Precision | Recall | F1 | FPR |
|---|---|---|---|---|
| 0.50 | 0.781 | 0.791 | 0.786 | 0.052 ✗ |
| 0.55 | 0.815 | 0.764 | 0.789 | 0.041 |
| **0.60** | **0.853** | 0.738 | **0.791** | **0.030** |
| 0.65 | 0.881 | 0.709 | 0.785 | 0.022 |
| 0.70 | 0.906 | 0.676 | 0.774 | 0.017 |

0.60 both clears the ceiling and happens to sit at the F1 maximum. Selecting on
F1 alone could land anywhere on the FPR curve; selecting on FPR alone would
drive the threshold to 1.0.

The chosen value is written into `ml/features.json` beside the feature order,
because it is a property of *this* fitted model rather than a constant — retrain
on different data and the point that meets the ceiling moves with it. The
backend and the Streamlit demo both read it from there, so a stale hardcoded 0.5
cannot end up serving a different verdict than the one these metrics describe.

**The honest caveat:** the threshold is selected on the test half of the split it
is then reported on. A clean estimate needs a third split. With 19 candidate
points and a single scalar being fitted the available overfitting is small, but
it is not zero, and the holdout is the check that keeps it honest.

---

## 7. What the model actually learned

![Feature importance](charts/feature_importance.png)

The ensemble spans 135 dimensions and has no readable decision path, so the UI
does not invent one. It surfaces which *inputs* were unusual — `tld_is_suspicious`,
`host_has_ip`, `brand_in_subdomain`, `host_has_punycode` and a dozen others get
plain-language readings in `services/scanner.py`, and everything else stays out
of the explanation rather than being dressed up as one.

### Recall is not uniform across threats

![Recall by category](charts/category_recall.png)

Malware URLs are the easiest: they carry raw IPs, non-standard ports and
executable extensions. Phishing is the hardest, and the reason is definitional —
**a phishing URL is engineered to look legitimate**. It is the adversarial class,
and a lexical model is fighting an opponent optimising directly against it.

This is the strongest argument for the layered design. The three reputation
feeds and the domain-forensics penalties sit behind the model precisely because
the class it is worst at is the class the product is named after.

---

## 8. The holdout, where it still fails

Every number above is computed on the corpora. A corpus can be internally
consistent and still not resemble the web. So there is a curated holdout of
~70 URLs that no corpus contributed: real banking and service logins, real
academic and news deep paths, and phishing URLs synthesised from documented
campaign shapes. (Live phishing URLs rot within days and cannot responsibly be
committed to a public repository.)

![Holdout](charts/holdout_comparison.png)

| | Accuracy | Precision | Recall | F1 |
|---|---|---|---|---|
| Model only | 0.714 | 0.742 | 0.657 | 0.697 |
| Full offline pipeline | 0.814 | 0.775 | 0.886 | 0.827 |

Two things to take from this.

**The corpus score does not transfer.** 0.79 F1 on held-out corpus rows becomes
0.70 on real URLs the corpus never contained. Anyone reporting a single corpus
number — including this project, once — is reporting something narrower than it
sounds.

**The layers earn their place.** Adding obfuscation decoding, typosquat
detection and the blended score takes F1 from 0.70 to 0.83 without the model
changing at all. The model has never seen a combosquat on a `.buzz` domain; the
typosquat and suspicious-TLD layers catch those without its help.

### The errors, named

False positives — real pages the system called risky:

```
https://mail.google.com/mail/u/0/#inbox              service subdomain + fragment
https://accounts.google.com/signin/v2/identifier     a real login flow
https://retail.onlinesbi.sbi/retail/login.htm        a real bank login
https://www.iitg.ac.in/cse/                          academic multi-part TLD
https://www.cloudflare.com/learning/.../phishing-attack/   the word "phishing"
```

Misses — phishing the system let through:

```
http://dhl-parcel-redelivery.buzz/tracking?id=8823412   combosquat, novel TLD
http://steamcommunlty.com/tradeoffer/new/               one-character typosquat
http://xn--pypal-4ve.com/signin                         punycode homograph
http://verify-account.paypal.com.evil-host.tk/webscr    brand-as-subdomain
```

Both lists are legible, and that is the point. `accounts.google.com/signin` and
`verify-account.paypal.com.evil-host.tk/webscr` are *lexically similar* — a
brand, a subdomain, a sign-in path. The genuine article and the attack are
built from the same parts, which is the fundamental limit of URL-only detection
and not something more feature engineering resolves.

---

## 9. The system around the model

Full detail in [ARCHITECTURE.md](ARCHITECTURE.md); the decisions worth stating
here are the ones that were not obvious.

### A cache does not fix a stampede

Two distinct problems, routinely conflated:

- The **cache** stops re-scanning a URL scanned recently. It answers requests
  arriving *after* a scan finished.
- **Coalescing** stops running the same scan twice concurrently. It answers
  requests arriving *while* a scan is in flight.

With ten tabs opening the same domain at once, the cache sees ten misses and
fires ten WHOIS lookups, because nothing has been written yet. `InFlightRegistry`
turns those into one lookup and nine awaiters. The order matters too — cache
first, then coalescing — or every caller in a stampede waits on a live scan
whose answer was already sitting in the cache.

### The cache key is the registered domain

Domain age, DNS records and reputation are domain-level facts. A per-URL key
would give a hit rate near zero while a user browses a single site.

### Everything external is optional

Each lookup runs concurrently under its own timeout budget — WHOIS 3.0s, DNS
2.5s, threat intel 4.5s, typosquat 1.0s — and each degrades to a documented
fallback rather than failing the scan. A verdict in 200ms without WHOIS beats a
complete one that arrives after the user has clicked. WHOIS in particular is
unreliable from cloud hosts, where port 43 is commonly blocked, so it fails
*visibly* — the UI says the lookup was unavailable instead of quietly scoring as
though the domain were old.

### The extension holds its state in the service worker

A Chrome popup is destroyed the moment it loses focus. Anything it owns dies
with it: a scan started in the popup is cancelled when the user clicks away, and
a cache it holds is empty on every open. So the MV3 service worker owns the
IndexedDB cache, the in-flight map and the single fetch path, and the popup is
deliberately dumb.

IndexedDB rather than `chrome.storage.local`: `storage.local` serialises the
whole value on every write, caps out around 10MB, and has no indexes, so
"evict the oldest entries" means reading every record back. IndexedDB gives a
keyed store with an index on insertion time, which is what an LRU actually needs.

### One pipeline, three interfaces

`backend/services/scanner.py` holds the analysis. The API serves it over HTTP;
the Streamlit demo imports and calls it directly when no backend is reachable,
which is what lets the demo deploy as a single self-contained app. Two copies of
this logic would drift, and the version a visitor clicks would stop matching the
version the tests cover.

### A rejected design

The previous line of development included a `dataset_lookup` service: load the
training corpora into hash sets at startup and short-circuit the pipeline when a
URL is found. It was removed rather than merged. On any URL the corpus contains
it reports a perfect answer; on a URL registered this morning — the only case
that matters — it contributes nothing. It is the same memorisation the grouped
split exists to expose, moved to serving time where no evaluation would catch it.

---

## 10. Performance

Measured by [`ml/bench_latency.py`](../ml/bench_latency.py), which reports the
three regimes separately because a single average across them would be
meaningless.

| Regime | Mean | p50 | p95 |
|---|---|---|---|
| **Offline pipeline** — decode, 135 features, ensemble, scoring | **37.3 ms** | 36.8 ms | 42.8 ms |
| **Cache hit** — second request for a known domain | <0.1 ms | <0.1 ms | <0.1 ms |
| **Cold, every feed unreachable** | 2,522 ms | 2,728 ms | 3,094 ms |

| | |
|---|---|
| Model inference, one URL | 20.6 ms |
| Model inference, batched | 0.031 ms/URL |

The model is not the bottleneck; the network is. Offline, a complete verdict
costs 37ms, and the ensemble is 20ms of that.

**The third row needs its caveat stated loudly.** That 2.5s was measured in an
environment where *no* external source was reachable — VirusTotal unkeyed,
PhishTank unkeyed, URLhaus returning 401, and outbound port 43 blocked so WHOIS
could not connect. Every number in it is a timeout expiring, not a lookup
completing, and `sources_available` was empty for all twelve URLs. It is
therefore an honest measurement of the **worst case**, and no evidence at all
about the normal one. A figure for a healthy deployment would need an
environment with working credentials and outbound DNS/WHOIS, and this report
does not have one.

Two things follow from it, and both are real.

**The degraded path is too slow.** Budgets are per-service — WHOIS 3.0s, DNS
2.5s, threat intel 4.5s, typosquat 1.0s — and concurrent, so a scan where
everything is down costs about as long as the longest budget. For a browser
extension, three seconds to say "I could not reach anything" is a bad trade
against 37ms to say "the model thinks this is fine". An overall scan deadline,
shorter than the sum of its parts, is on the [roadmap](ROADMAP.md).

**A dead feed should announce itself.** URLhaus needed no credentials when this
was written, and abuse.ch has since required an `Auth-Key`; the endpoint answers
401 without one. The code caught the exception and degraded correctly, but
silently, so the feed looked permanently down rather than unconfigured. It now
checks for the key first, skips the doomed request entirely, and reports
`no URLHAUS_AUTH_KEY set` as the reason. Degrading gracefully is not the same as
degrading legibly, and only the second one gets fixed.

This is why three caching layers exist: the expensive path is the network, and
it should be walked once per domain rather than once per request.

Three layers, each answering a different question:

| Layer | Lives in | Survives | Answers |
|---|---|---|---|
| IndexedDB | The extension's service worker | Browser restarts | "Have *I* seen this domain?" |
| In-flight map | Service worker + server | Nothing; it is per-process | "Is this scan already running?" |
| LRU + TTL | The server | Process lifetime | "Has *anyone* seen this domain?" |

---

## 11. Threats to validity

Stated plainly, because a report that lists none is not being careful.

1. **The threshold is selected on the data it is reported on.** Section 6. Small,
   but real.
2. **A single grouped split is one sample.** Adding PhishTank's 1,108 URLs
   re-partitioned the domain groups and moved XGBoost's precision by 5 points
   with no change to the model. The grouped estimate has meaningful variance and
   this report quotes one draw of it. Repeated splits with a confidence interval
   would be the fix.
3. **The label-noise filter is a judgement.** It removes 31% of the positive
   class on a reputation heuristic. Its cost has not been quantified by hand
   labelling.
4. **The legitimate class is 30% synthetic.** Tranco supplies domains; the URLs
   around them are generated. The generator was written to avoid the obvious
   giveaways, but a generator is still a model of legitimate traffic rather than
   a sample of it.
5. **The holdout is 70 URLs.** Indicative, not conclusive; its confidence
   intervals are wide.
6. **The phishing class is 2016-era**, apart from ~15,000 rows from the live
   feeds. Phishing shapes drift, and a time-based split would measure that. This
   one does not.
7. **Section 5's decomposition leaves ~2 points unattributed.** The storage
   channel and the scheme channel are measured; the remainder is assumed to be
   threshold placement and split variance rather than shown to be.

---

## 12. What I would do next

In the order the evidence says they matter.

1. **Repeated grouped splits with a confidence interval**, replacing the single
   draw quoted throughout this report. Threat #2 is the one most likely to be
   quietly misleading a reader, and section 5's remaining ~2 points would
   probably disappear into the interval.
2. **A time-based split** — train on URLs reported before date *T*, test after.
   Closer to deployment than a grouped split, because phishing drifts.
3. **Fresh phishing data.** Everything else is downstream of the 2016 corpus.
   The PhishTank and OpenPhish loaders exist and run; they need a scheduled
   fetch rather than a one-off file.
4. **Hand-label a sample of what the noise filter removes**, to put a number on
   threat #3.
5. **A character-level model as a fourth ensemble member.** Lexical features are
   hand-designed and miss patterns nobody thought to encode.
6. **A held-out calibration split**, so the threshold is not selected on the
   reported data.

Longer list, including the backend and extension work, in
[ROADMAP.md](ROADMAP.md).

---

## Reproducing everything here

```bash
pip install -r requirements.txt
python ml/download_data.py     # URLhaus + OpenPhish; ISCX and Tranco are in-repo
python ml/train.py             # ~25 min → model.pkl, features.json, metrics.json
python ml/evaluate.py          # → docs/charts/*.png
python ml/ablation.py          # → the section 5 ladder
python ml/leak_probe.py        # → the section 5 decomposition
pytest                         # 209 tests
```

Every number in this report comes from `ml/artifacts/metrics.json`,
`ml/artifacts/ablation.json` or `ml/artifacts/leak_probe.json`, all regenerated
by those commands.

---

## Related

- [README.md](../README.md) — what this is, and how to run it
- [ARCHITECTURE.md](ARCHITECTURE.md) — the system this model sits inside
- [FEATURES.md](FEATURES.md) — all 135 features, generated from the extractor
- [PRD.md](PRD.md) — the requirements these numbers are measured against
- [ROADMAP.md](ROADMAP.md) — what is done, what is next, what is out of scope

# Reproducibility Package — Remote-Controlled WebViews in Android Applications

**Author:** Artsiom Sandarovich (Student ID 73981), Computer Science, Vistula University  
**Course:** Architecture of Computers (CII3SE003CI), Winter Semester 2026/2027  
**Paper Title:** *Remote-Controlled WebViews in Android Applications: Static Prevalence and Limits of Prototype Screening*

---

## 1. Contents of This Reproducibility Package

- `download_pilot.py` — Reproducible downloader that queries the public F-Droid repository API (`https://f-droid.org/api/v1/packages/<package_id>`) and downloads the 20 open-source Android APKs (`<= 55 MB`) into `apks_pilot/`.
- `extract_features.py` — Static bytecode and archive analyser built on `androguard` (v4.1.4). Parses each APK without execution, extracts the seven binary indicators (`f1`–`f7`), computes the additive score (`0`–`7`) and boolean `rcw_candidate` flag, and inspects every DEX class that invokes `WebView.loadUrl`, `loadDataWithBaseURL`, or `loadData`.
- `requirements.txt` — Python package dependencies (`androguard==4.1.4`).
- `out/pilot_features.csv` — Raw per-APK measurements for all 20 analysed F-Droid packages (size in KB, 16-character SHA-256 prefix, indicators `f1`–`f7`, score, `rcw_candidate`, status, and runtime in seconds).
- `out/inspection_details.json` — Raw bytecode cross-reference inspection output for all 20 packages, listing exact `loadUrl` caller classes, `setJavaScriptEnabled` caller classes, `addJavascriptInterface` caller classes, HTTP client class counts, co-occurring classes, packaged `.so` paths, and URL/MIME string constants referenced inside each caller class.

---

## 2. How to Reproduce the Experiment

### Step 1: Create a Python Virtual Environment and Install Dependencies

```powershell
py -m venv analysis\venv
.\analysis\venv\Scripts\python.exe -m pip install --upgrade pip
.\analysis\venv\Scripts\python.exe -m pip install -r analysis\requirements.txt
```

### Step 2: Download the 20 F-Droid APKs

```powershell
.\analysis\venv\Scripts\python.exe analysis\download_pilot.py
```

This downloads the 20 APK binaries into `analysis/apks_pilot/`.

### Step 3: Run the Static Feature Extractor and Bytecode Inspector

```powershell
.\analysis\venv\Scripts\python.exe analysis\extract_features.py
```

This writes:
- `analysis/out/pilot_features.csv`
- `analysis/out/inspection_details.json`

---

## 3. Scope and Limitations

- All analysis is strictly static; no APK is installed or executed.
- Automated requests to the direct CICMalDroid 2020 archive URLs return an HTML landing page because access requires manual institutional registration and password retrieval. Consequently, the automated reproducibility script fetches and verifies the 20-package F-Droid corpus directly.
- Indicator 5 (`f5_net_webview_cooccur`) records class-level co-occurrence of HTTP clients and WebView load methods rather than full inter-procedural taint propagation.

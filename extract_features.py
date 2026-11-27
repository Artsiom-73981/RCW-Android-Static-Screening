"""Static RCW-candidate feature extractor (pilot).

Parses each APK statically with androguard (no execution) and records the
seven indicators from the proposal, plus the boolean RCW-candidate rule.
Outputs a CSV and prints a short summary. APKs that fail to parse are logged
as 'unprocessed' rather than dropped.
"""
import csv
import hashlib
import json
import os
import re
import sys
import glob
import time
import traceback

# Silence androguard's very verbose loguru DEBUG output before import.
from loguru import logger
logger.remove()

from androguard.misc import AnalyzeAPK

HTTP_RE = re.compile(rb"https?://")
ENGINE_SO = ("libunity.so", "libil2cpp.so", "libflutter.so", "libmain.so")
REMOTE_CFG_PREFIXES = (
    "Lcom/google/firebase/remoteconfig/",
    "Lcom/onesignal/",
)


def caller_classes(dx, class_desc, method_name):
    """Return the set of class descriptors that call class_desc->method_name."""
    out = set()
    try:
        for m in dx.find_methods(classname=re.escape(class_desc),
                                 methodname="^" + method_name + "$"):
            for ref in m.get_xref_from():
                caller = ref[0]
                name = getattr(caller, "name", None) or getattr(caller, "orig_class", None)
                out.add(str(name))
    except Exception:
        pass
    return out


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def analyze(path):
    t0 = time.time()
    sha = sha256_file(path)
    size_kb = os.path.getsize(path) // 1024
    a, dvms, dx = AnalyzeAPK(path)
    if not isinstance(dvms, list):
        dvms = [dvms]

    # WebView-related callers
    load_url = (caller_classes(dx, "Landroid/webkit/WebView;", "loadUrl")
                | caller_classes(dx, "Landroid/webkit/WebView;", "loadDataWithBaseURL")
                | caller_classes(dx, "Landroid/webkit/WebView;", "loadData"))
    js_enabled = caller_classes(dx, "Landroid/webkit/WebSettings;", "setJavaScriptEnabled")
    bridge = caller_classes(dx, "Landroid/webkit/WebView;", "addJavascriptInterface")
    webview_any = (load_url | js_enabled | bridge
                   | caller_classes(dx, "Landroid/webkit/WebView;", "getSettings")
                   | caller_classes(dx, "Landroid/webkit/WebView;", "<init>"))

    # HTTP client caller classes
    http_clients = (caller_classes(dx, "Ljava/net/URL;", "openConnection")
                    | caller_classes(dx, "Lokhttp3/OkHttpClient;", ".*")
                    | caller_classes(dx, "Lretrofit2/Retrofit;", ".*")
                    | caller_classes(dx, "Ljava/net/HttpURLConnection;", ".*"))

    # http/https string constants anywhere in the DEX pool
    has_http_string = False
    for d in dvms:
        try:
            for s in d.get_strings():
                b = s.encode("utf-8", "ignore") if isinstance(s, str) else s
                if HTTP_RE.search(b):
                    has_http_string = True
                    break
        except Exception:
            pass
        if has_http_string:
            break

    # remote-config SDK classes present
    remote_cfg = False
    try:
        for c in dx.get_classes():
            cn = str(c.name)
            if cn.startswith(REMOTE_CFG_PREFIXES):
                remote_cfg = True
                break
    except Exception:
        pass

    # custom native .so (excluding known engines)
    native_so = []
    for f in a.get_files():
        fl = f.lower()
        if fl.startswith("lib/") and fl.endswith(".so"):
            base = fl.rsplit("/", 1)[-1]
            if base not in ENGINE_SO:
                native_so.append(f)

    f1 = bool(webview_any)
    f2 = bool(js_enabled)
    f3 = bool(bridge)
    f4 = bool(load_url) and has_http_string
    f5_classes = load_url & http_clients
    f5 = bool(f5_classes)
    f5_pkg = bool(load_url) and bool(http_clients)
    f6 = remote_cfg
    f7 = bool(native_so)

    score = sum([f1, f2, f3, f4, f5, f6, f7])
    rcw_candidate = f1 and f2 and f4 and (f5 or f6)
    rcw_pkg_baseline = f1 and f2 and f4 and (f5_pkg or f6)

    # Collect bytecode inspection details for loadUrl caller classes
    caller_details = {}
    for cls_name in sorted(load_url)[:10]:
        cls_strings = []
        try:
            for s_analysis in dx.get_strings():
                for ref_cls, ref_meth in s_analysis.get_xref_from():
                    if str(ref_cls.name) == cls_name:
                        val = str(s_analysis.get_value())
                        if any(k in val for k in ("http://", "https://", "file://", "about:", "text/html", "javascript:")):
                            if val not in cls_strings:
                                cls_strings.append(val[:120])
        except Exception:
            pass
        caller_details[cls_name] = cls_strings[:10]

    dt = round(time.time() - t0, 1)
    return {
        "apk": os.path.basename(path),
        "size_kb": size_kb,
        "sha256": sha[:16],
        "f1_webview": int(f1),
        "f2_js_enabled": int(f2),
        "f3_js_bridge": int(f3),
        "f4_nonlocal_url": int(f4),
        "f5_net_webview_cooccur": int(f5),
        "f6_remote_config": int(f6),
        "f7_native_so": int(f7),
        "score": score,
        "rcw_candidate": int(rcw_candidate),
        "f5_pkg_cooccur": int(f5_pkg),
        "rcw_pkg_baseline": int(rcw_pkg_baseline),
        "status": "ok",
        "seconds": dt,
        "_details": {
            "load_url_classes": sorted(load_url),
            "js_enabled_classes": sorted(js_enabled),
            "bridge_classes": sorted(bridge),
            "http_client_classes_count": len(http_clients),
            "cooccur_classes": sorted(f5_classes),
            "native_so_samples": native_so[:5],
            "caller_url_strings": caller_details,
        }
    }


from concurrent.futures import ProcessPoolExecutor, as_completed


def main():
    apk_dir = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "apks_pilot")
    out_csv = os.path.join(os.path.dirname(__file__), "out", "pilot_features.csv")
    out_json = os.path.join(os.path.dirname(__file__), "out", "inspection_details.json")
    os.makedirs(os.path.dirname(out_csv), exist_ok=True)

    apks = sorted(glob.glob(os.path.join(apk_dir, "*.apk")))
    rows, unprocessed, times, details_map = [], [], [], {}

    with ProcessPoolExecutor(max_workers=4) as pool:
        fut_to_path = {pool.submit(analyze, p): p for p in apks}
        for fut in as_completed(fut_to_path):
            p = fut_to_path[fut]
            name = os.path.basename(p)
            try:
                row = fut.result()
                dt = row["seconds"]
                times.append(dt)
                details_map[name] = row.pop("_details", {})
                print(f"analyzed {name} in {dt:.1f}s (score={row['score']}, RCW={row['rcw_candidate']})", flush=True)
                rows.append(row)
            except Exception as e:
                unprocessed.append(name)
                print(f"UNPROCESSED {name}: {e}", file=sys.stderr)
                traceback.print_exc()

    rows.sort(key=lambda r: r["apk"])

    fields = ["apk", "size_kb", "sha256", "f1_webview", "f2_js_enabled", "f3_js_bridge", "f4_nonlocal_url",
              "f5_net_webview_cooccur", "f6_remote_config", "f7_native_so",
              "score", "rcw_candidate", "f5_pkg_cooccur", "rcw_pkg_baseline", "status", "seconds"]
    with open(out_csv, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)

    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(details_map, f, indent=2)

    print("\n=== SUMMARY ===")
    print(f"processed:   {len(rows)}")
    print(f"unprocessed: {len(unprocessed)} {unprocessed}")
    for r in rows:
        print(f"  {r['apk']:<42} score={r['score']} "
              f"wv={r['f1_webview']} js={r['f2_js_enabled']} bridge={r['f3_js_bridge']} "
              f"url={r['f4_nonlocal_url']} net={r['f5_net_webview_cooccur']} "
              f"cfg={r['f6_remote_config']} so={r['f7_native_so']} "
              f"RCW={r['rcw_candidate']}")
    if times:
        avg = sum(times) / len(times)
        print(f"\ntiming: avg {avg:.1f}s/APK, max {max(times):.1f}s, min {min(times):.1f}s")
    print(f"\nCSV: {out_csv}")
    print(f"JSON: {out_json}")


if __name__ == "__main__":
    main()

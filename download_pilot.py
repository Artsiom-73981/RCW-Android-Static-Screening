"""Download a small pilot set of APKs from F-Droid to validate the pipeline.

F-Droid apps are open-source and freely downloadable. This only fetches a
handful of packages to confirm that downloads and androguard parsing work
before committing to the full experiment.
"""
import json
import os
import sys
import urllib.request

OUT = os.path.join(os.path.dirname(__file__), "apks_pilot")
os.makedirs(OUT, exist_ok=True)

# A small, varied smoke-test set. AnkiDroid and K-9 Mail rely heavily on
# WebView (local content), so they are useful positive checks for the
# WebView-related features.
APP_IDS = [
    "com.ichi2.anki",                      # AnkiDroid - flashcards (heavy WebView use)
    "com.fsck.k9",                         # K-9 Mail - email client (WebView for HTML mail)
    "org.fdroid.fdroid",                   # F-Droid client - app repository
    "org.schabi.newpipe",                  # NewPipe - media player
    "org.wikipedia",                       # Wikipedia - hybrid article reader (WebView + network)
    "com.nononsenseapps.feeder",           # Feeder - RSS reader
    "net.frju.flym",                       # Flym - RSS reader (WebView article rendering)
    "de.danoeh.antennapod",                # AntennaPod - podcast manager (show notes / network)
    "io.github.hidroh.materialistic",      # Materialistic - Hacker News reader (WebView + HTTP)
    "org.quantumbadger.redreader",         # RedReader - Reddit client (WebView + network)
    "com.keylesspalace.tusky",             # Tusky - Mastodon client
    "org.briarproject.briar.android",      # Briar - P2P messaging
    "com.amaze.filemanager",               # Amaze File Manager - utility
    "org.videolan.vlc",                    # VLC - media player
    "net.osmand.plus",                     # OsmAnd~ - offline maps
    "com.duckduckgo.mobile.android",       # DuckDuckGo - WebView-based browser
    "acr.browser.lightning",               # Lightning Browser - lightweight WebView browser
    "de.markusfisch.android.binaryeye",    # Binary Eye - barcode scanner utility
    "org.secuso.privacyfriendlytodolist",  # Privacy Friendly To-Do List - utility
    "com.simplemobiletools.gallery.pro",   # Simple Gallery Pro - utility
    "me.ccrama.redditslide",               # Slide for Reddit - WebView + network
    "com.artifex.mupdf.viewer.app",        # MuPDF viewer - document utility
    "org.tasks",                           # Tasks.org - productivity
    "eu.faircode.email",                   # FairEmail - email client (WebView)
    "de.baumann.browser",                  # FOSS Browser - WebView browser
    "org.adaway",                          # AdAway - network utility / ad blocker
    "com.termux",                          # Termux - terminal emulator
    "org.kde.kdeconnect_tp",               # KDE Connect - device sync
    "com.kunzisoft.keepass.libre",         # KeePassDX - password manager
    "org.fossify.notes",                   # Fossify Notes - notes utility
]
TARGET_COUNT = 20

API = "https://f-droid.org/api/v1/packages/{}"
REPO = "https://f-droid.org/repo/{}_{}.apk"


def fetch_json(url):
    req = urllib.request.Request(url, headers={"User-Agent": "research-pilot/1.0"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def download(url, dest):
    req = urllib.request.Request(url, headers={"User-Agent": "research-pilot/1.0"})
    with urllib.request.urlopen(req, timeout=180) as r, open(dest, "wb") as f:
        f.write(r.read())


def main():
    existing = [f for f in os.listdir(OUT) if f.endswith(".apk")]
    count = len(existing)
    for app_id in APP_IDS:
        if count >= TARGET_COUNT:
            break
        if any(f.startswith(app_id + "_") for f in os.listdir(OUT)):
            print(f"skip  {app_id} (already downloaded)")
            continue
        try:
            meta = fetch_json(API.format(app_id))
            vcode = meta.get("suggestedVersionCode") or meta["packages"][0]["versionCode"]
            url = REPO.format(app_id, vcode)
            dest = os.path.join(OUT, f"{app_id}_{vcode}.apk")
            print(f"get   {app_id} v{vcode} ...", flush=True)
            download(url, dest)
            kb = os.path.getsize(dest) // 1024
            if kb > 55000:
                print(f"drop  {app_id} ({kb} KB too large for fast static pass)")
                os.remove(dest)
                continue
            count += 1
            print(f"ok    [{count}/{TARGET_COUNT}] {app_id} -> {kb} KB")
        except Exception as e:
            print(f"FAIL  {app_id}: {e}", file=sys.stderr)
    print(f"Total APKs in {OUT}: {count}")


if __name__ == "__main__":
    main()

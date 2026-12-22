"""Rebuild apps/scanner/brands.json: which certificates well-known companies sign their Android apps with.

    python build_brand_certs.py

The fingerprints come from the asset-links file each company publishes on its own website, read through
Google's public Digital Asset Links service. Package names were checked on Google Play on 2026-12-22.
Companies without a published list have no `sites`: for them the scanner compares names only.
"""

import datetime
import json
import sys
import urllib.parse
import urllib.request
from pathlib import Path

TARGET = Path(__file__).parent / "malware_detection_platform" / "apps" / "scanner" / "brands.json"
API = "https://digitalassetlinks.googleapis.com/v1/statements:list?"

# name, words in a title, sites with a published list, packages. Packages marked "-" are never on such a list.
BRANDS = [
    ("PhonePe", ["phonepe", "phone pe"], ["www.phonepe.com"], ["com.phonepe.app", "-com.phonepe.app.business"]),
    ("Paytm", ["paytm"], ["paytm.com", "p.paytm.me"], ["net.one97.paytm", "-com.paytm.business"]),
    ("Google Pay", ["google pay", "gpay", "g pay"], ["pay.google.com"],
     ["com.google.android.apps.nbu.paisa.user", "com.google.android.apps.walletnfcrel"]),
    ("CRED", [], ["cred.club", "link.cred.club"], ["com.dreamplug.androidapp"]),
    ("MobiKwik", ["mobikwik"], ["www.mobikwik.com"], ["com.mobikwik_new", "com.mobikwik.business"]),
    ("Amazon", ["amazon", "amazon pay", "amazon shopping"], ["www.amazon.in", "amazon.in"],
     ["in.amazon.mShop.android.shopping", "com.amazon.mShop.android.shopping", "in.amazon.mShop.android.amazon.pay"]),
    ("Flipkart", ["flipkart"], ["www.flipkart.com"], ["com.flipkart.android"]),
    ("Airtel", ["airtel", "airtel thanks"], ["www.airtel.in"], ["com.myairtelapp"]),
    ("PayPal", ["paypal"], ["www.paypal.com"], ["com.paypal.android.p2pmobile"]),
    ("WhatsApp", ["whatsapp"], ["whatsapp.com"], ["com.whatsapp", "com.whatsapp.w4b"]),
    ("Facebook", ["facebook"], ["facebook.com"], ["com.facebook.katana", "com.facebook.lite", "com.facebook.orca"]),
    ("Instagram", ["instagram"], ["instagram.com"], ["com.instagram.android", "com.instagram.lite"]),
    ("Telegram", ["telegram"], ["telegram.me"], ["org.telegram.messenger", "org.telegram.messenger.web"]),
    ("Groww", ["groww"], ["groww.in", "app.groww.in"], ["com.nextbillion.groww"]),
    ("Zerodha", ["zerodha", "zerodha kite"], ["kite.zerodha.com"], ["com.zerodha.kite3"]),
    ("Navi", [], ["navi.com"], ["com.naviapp"]),
    ("Policybazaar", ["policybazaar"], ["www.policybazaar.com"], ["com.policybazaar"]),
    ("UMANG", [], ["web.umang.gov.in"], ["in.gov.umang.negd.g2c"]),
    ("DigiLocker", ["digilocker"], ["www.digilocker.gov.in"], ["com.digilocker.android"]),
    ("State Bank of India", ["sbi", "yono", "state bank of india", "sbi yono"], [],
     ["-com.sbi.lotusintouch", "-com.sbi.upi", "-com.ge.capital.konysbiapp", "-com.sbi.SBIFreedomPlus"]),
    ("HDFC Bank", ["hdfc", "hdfc bank", "payzapp"], [], ["-com.hdfcbank.android.now", "-com.hdfcbank.payzapp", "-com.snapwork.hdfc"]),
    ("ICICI Bank", ["icici", "icici bank", "imobile"], [], ["-com.csam.icici.bank.imobile", "-com.icicibank.pockets"]),
    ("Axis Bank", ["axis bank", "axis mobile"], [], ["-com.axis.mobile"]),
    ("Kotak Mahindra Bank", ["kotak"], [],
     ["-com.msf.kbank.mobile", "-com.kotak811mobilebankingapp.instantsavingsupiscanandpayrecharge"]),
    ("Punjab National Bank", ["pnb", "pnb one", "punjab national bank"], [], ["-com.Version1"]),
    ("Bank of Baroda", ["bank of baroda", "bob world"], [], ["-com.bankofbaroda.mconnect"]),
    ("Canara Bank", ["canara", "canara bank"], [], ["-com.canarabank.mobility"]),
    ("Union Bank of India", ["union bank of india", "union ease"], [], ["-com.infrasoft.uboi"]),
    ("IDFC FIRST Bank", ["idfc", "idfc first bank"], [], ["-com.idfcfirstbank.optimus"]),
    ("IndusInd Bank", ["indusind", "indusind bank"], [], ["-com.indusind.indie", "-com.mgs.induspsp"]),
    ("YES BANK", ["yes bank"], [], ["-com.yesbank.yespaynext"]),
    ("Federal Bank", ["federal bank", "fedmobile"], [], ["-com.fedmobile"]),
    ("RBL Bank", ["rbl bank", "rbl mybank"], [], ["-com.rblbank.mobank"]),
    ("BHIM", ["bhim upi", "bhim app", "bhim pay"], [], ["-in.org.npci.upiapp"]),
    ("Freecharge", ["freecharge"], [], ["-com.freecharge.android"]),
    ("Aadhaar (UIDAI)", ["aadhaar", "maadhaar", "aadhar"], [], ["-in.gov.uidai.pehchaan", "-in.gov.uidai.mAadhaarPlus"]),
    ("mParivahan", ["mparivahan", "rto challan", "e challan"], [], ["-com.nic.mparivahan"]),
]
EXACT = {"WhatsApp", "Facebook", "Instagram", "Telegram", "Amazon", "Airtel"}  # often named honestly by others


def published(site):
    url = API + urllib.parse.urlencode({"source.web.site": f"https://{site}",
                                        "relation": "delegate_permission/common.handle_all_urls"})
    with urllib.request.urlopen(url, timeout=30) as response:
        return [s["target"]["androidApp"] for s in json.load(response).get("statements", [])
                if "androidApp" in s.get("target", {})]


def main():
    brands = []
    for name, words, sites, packages in BRANDS:
        prints = {p.lstrip("-"): set() for p in packages}
        for site in sites:
            for app in published(site):
                if app["packageName"] in prints:
                    prints[app["packageName"]].add(app["certificate"]["sha256Fingerprint"].replace(":", "").lower())
        missing = [p for p in packages if not p.startswith("-") and not prints[p]]
        if missing:
            sys.exit(f"{name}: no published certificate for {missing}; brands.json was not changed")
        brands.append({"name": name, "names": words, "exact": name in EXACT, "source": sites[0] if sites else "",
                       "packages": {p: sorted(v) for p, v in prints.items()}})
    TARGET.write_text(json.dumps({"built": datetime.date.today().isoformat(), "brands": brands}, indent=1,
                                 ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{len(brands)} companies, {sum(len(v) for b in brands for v in b['packages'].values())} certificates")


if __name__ == "__main__":
    main()

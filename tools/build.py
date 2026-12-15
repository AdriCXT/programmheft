#!/usr/bin/env python3
"""Baut die Schnitzeljagd (index.html) aus geheim/raetsel.json + tools/hunt.src.html.

  python3 tools/build.py            (im Repo-Ordner ausführen)

Sicherheit:
  * Lösungen stehen NIE in der index.html. Pro Station wird ein Schlüssel aus der
    Antwort abgeleitet: PBKDF2-SHA256(normalisierte Antwort, salt, ITER).
  * Jede richtige Antwort-Variante entschlüsselt (AES-256-GCM) einen Zufallsschlüssel.
    Mit ihm lässt sich die nächste Station öffnen. Station 2–5 und das Finale samt
    Geheimwort sind also verschlüsselt und erst mit der vorigen Lösung lesbar.
  * geheim/ steht in .gitignore und darf nie hochgeladen werden.
"""
import base64, json, os, random, re, sys, unicodedata
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

ITER = 300_000
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CFG = os.path.join(ROOT, "geheim", "raetsel.json")
SRC = os.path.join(ROOT, "tools", "hunt.src.html")
OUT = os.path.join(ROOT, "index.html")
PUBLIC_FIELDS = ("titel", "untertitel", "text", "visual", "frage", "platzhalter", "tipp")


def norm(s: str) -> str:
    """Muss exakt der Funktion norm() in hunt.src.html entsprechen."""
    s = s.strip().lower()
    s = re.sub(r"^(der|die|das|la|il|the)\s+", "", s)
    for a, b in (("ä", "ae"), ("ö", "oe"), ("ü", "ue"), ("ß", "ss")):
        s = s.replace(a, b)
    s = "".join(c for c in unicodedata.normalize("NFD", s) if unicodedata.category(c) != "Mn")
    return re.sub(r"[^a-z0-9]", "", s)


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def seal(key: bytes, data: bytes) -> str:
    iv = os.urandom(12)
    return b64(iv + AESGCM(key).encrypt(iv, data, None))


def kdf(word: str, salt: bytes) -> bytes:
    return PBKDF2HMAC(hashes.SHA256(), 32, salt, ITER).derive(word.encode())


def public(st: dict) -> dict:
    return {k: st[k] for k in PUBLIC_FIELDS if k in st}


def main():
    cfg = json.load(open(CFG, encoding="utf-8"))
    stations, finale = cfg["stationen"], cfg["finale"]
    n = len(stations)
    keys = [None] + [os.urandom(32) for _ in range(n)]  # keys[i] öffnet Station i (bzw. keys[n] das Finale)

    stages = []
    for i, st in enumerate(stations):
        variants = sorted({norm(a) for a in st["antworten"]})
        if not variants or "" in variants:
            sys.exit(f"Station {i+1}: leere Antwort nach Normalisierung")
        salt = os.urandom(16)
        wraps = [seal(kdf(v, salt), keys[i + 1]) for v in variants]
        random.shuffle(wraps)
        stages.append({"salt": b64(salt), "wraps": wraps})

    sealed = []
    for i in range(1, n):
        c = public(stations[i]); c["got"] = stations[i - 1]["fragment"]
        sealed.append(seal(keys[i], json.dumps(c, ensure_ascii=False).encode()))
    fin = dict(finale); fin["got"] = stations[-1]["fragment"]
    sealed.append(seal(keys[n], json.dumps(fin, ensure_ascii=False).encode()))

    data = {"iter": ITER, "count": n, "start": public(stations[0]), "stages": stages, "sealed": sealed}
    tpl = open(SRC, encoding="utf-8").read()
    html = tpl.replace("__DATA__", json.dumps(data, ensure_ascii=False))

    # Leck-Prüfung: Klartext-Teil (alles außer den Base64-Blobs) darf keine Lösung enthalten
    plain = norm(tpl + json.dumps(data["start"], ensure_ascii=False))
    secrets = [finale["wort"]] + [a for st in stations for a in st["antworten"]] + [st["fragment"] for st in stations]
    for s in secrets:
        v = norm(s)
        if len(v) >= 4 and v in plain:
            sys.exit(f"ABBRUCH: „{s}“ stünde im Klartext in der Seite.")
    open(OUT, "w", encoding="utf-8").write(html)
    print(f"OK: {OUT} ({len(html)//1024} KB), {n} Stationen, Geheimwort verschlüsselt.")


if __name__ == "__main__":
    main()

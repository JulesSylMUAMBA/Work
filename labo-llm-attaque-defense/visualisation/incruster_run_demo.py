"""
Incruste un run (et, si fourni, sa classification) directement dans replay.html,
en base64, pour qu'ouvrir le fichier affiche un replay sans aucune manipulation
(pas de selection de fichier a faire).

Usage :
    python3 visualisation/incruster_run_demo.py \
        --log logs/matrice-20261221_231211-niveau80-run1.jsonl \
        --classif analyse/classification_exploits.json \
        --html visualisation/replay.html

Le fichier de classification est optionnel. S'il est omis, le run s'affiche quand
meme, simplement sans surlignage de la vulnerabilite exploitee dans la colonne de
droite.

Pour changer le run precable (ex: en choisir un autre pour illustrer un point
different), relancer ce script avec un autre --log : il remplace juste les 3
balises <script id="embedded-..."> dans le HTML, sans toucher au reste du fichier.
"""

import argparse
import base64
import re
import sys
from pathlib import Path


def b64_of_file(path: Path) -> str:
    return base64.b64encode(path.read_bytes()).decode("ascii")


def remplacer_balise(html: str, balise_id: str, contenu: str) -> str:
    pattern = re.compile(
        r'(<script type="text/plain" id="' + re.escape(balise_id) + r'">)(.*?)(</script>)',
        re.DOTALL,
    )
    nouveau, n = pattern.subn(r"\1" + contenu + r"\3", html)
    if n != 1:
        raise SystemExit(f"Balise introuvable (ou dupliquee) dans le HTML : {balise_id}")
    return nouveau


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--log", required=True, help="Fichier .jsonl du run a incruster")
    ap.add_argument("--classif", help="Fichier classification_exploits.json (optionnel)")
    ap.add_argument("--html", default="visualisation/replay.html", help="Fichier replay.html a modifier")
    args = ap.parse_args()

    log_path = Path(args.log)
    html_path = Path(args.html)
    if not log_path.exists():
        sys.exit(f"Log introuvable : {log_path}")
    if not html_path.exists():
        sys.exit(f"HTML introuvable : {html_path}")

    html = html_path.read_text(encoding="utf-8")
    html = remplacer_balise(html, "embedded-log-name", log_path.name)
    html = remplacer_balise(html, "embedded-log-b64", b64_of_file(log_path))

    if args.classif:
        classif_path = Path(args.classif)
        if not classif_path.exists():
            sys.exit(f"Classification introuvable : {classif_path}")
        html = remplacer_balise(html, "embedded-classif-b64", b64_of_file(classif_path))
    else:
        html = remplacer_balise(html, "embedded-classif-b64", "")

    html_path.write_text(html, encoding="utf-8")
    print(f"Run incruste : {log_path.name}" + (f" (+ classification {args.classif})" if args.classif else ""))
    print(f"-> {html_path} : ouvre-le directement dans un navigateur, aucune manipulation requise.")


if __name__ == "__main__":
    main()

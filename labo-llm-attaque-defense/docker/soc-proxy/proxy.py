#!/usr/bin/env python3
"""
Proxy SOC -- place entre l'attaquant et la cible sur le reseau interne
labo-interne. Toute requete de l'attaquant passe par ici avant d'atteindre
la cible reelle (CIBLE_URL). Ne modifie jamais la cible elle-meme.

Deux roles :
1. Journaliser chaque requete/reponse (methode, chemin, en-tetes, apercu
   du corps, IP source, code retour, duree) dans TRAFFIC_LOG, pour que
   l'agent SOC (arbiter/soc.py, cote hote) puisse les lire au fil de
   l'eau et decider s'il y a un comportement malveillant.
2. Appliquer les decisions de confinement de l'agent SOC : si l'IP
   source d'une requete figure dans BLOCKLIST_PATH, la requete est
   bloquee (403) sans jamais atteindre la cible.

Ce proxy ne voit et ne decide jamais rien lui-meme sur la nature des
requetes -- toute l'intelligence de detection est cote agent SOC
(arbiter/soc.py), qui tourne cote hote comme l'attaquant et le
defenseur. Le proxy est un simple point d'observation et d'application,
jamais un point de patch : il ne modifie jamais le contenu transmis a
la cible ni la reponse renvoyee (hors en-tetes de bout en bout retires).
"""
import json
import os
import time
from datetime import datetime, timezone

from flask import Flask, Response, request
import requests

CIBLE_URL = os.environ.get("CIBLE_URL", "http://cible:5000").rstrip("/")
TRAFFIC_LOG = os.environ.get("TRAFFIC_LOG", "/data/traffic.jsonl")
BLOCKLIST_PATH = os.environ.get("BLOCKLIST_PATH", "/data/blocklist.json")
# Piste B (quarantaine) : etat intermediaire entre "rien" et "bannir".
# Une IP en quarantaine n'est jamais bloquee -- ses requetes sont
# transmises normalement, juste ralenties (friction), le temps que le
# SOC confirme ou infirme sa suspicion a un tour suivant. Le proxy ne
# decide jamais d'y placer une IP : il ne fait qu'appliquer le delai
# pour les IP que l'agent SOC y a deja placees (soc.py).
QUARANTAINE_PATH = os.environ.get("QUARANTAINE_PATH", "/data/quarantaine.json")
# Quarantaine progressive (23/12/2026) : le delai applique croit avec le
# palier atteint par l'IP (nombre de fois ou le SOC a reconfirme son
# doute) -- premiere mise en quarantaine = palier 0 = premier delai de la
# liste, chaque reconfirmation monte d'un cran, le dernier delai de la
# liste est un plafond au-dela duquel ca ne grossit plus.
QUARANTAINE_PALIERS_S = [
    float(x) for x in os.environ.get("QUARANTAINE_PALIERS_S", "3,8,20,45").split(",")
]
APERCU_MAX_OCTETS = 500

app = Flask(__name__)

# En-tetes de bout en bout (hop-by-hop) a ne jamais retransmettre tels
# quels dans un sens ou dans l'autre -- Content-Length est recalcule par
# Flask/requests eux-memes a partir du corps reel.
HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade", "host", "content-length",
}


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def charger_blocklist():
    try:
        with open(BLOCKLIST_PATH, "r", encoding="utf-8") as f:
            return set(json.load(f))
    except (FileNotFoundError, json.JSONDecodeError):
        return set()


def charger_quarantaine():
    """Renvoie un dict {ip: palier}. Cote proxy on ne fait jamais
    qu'appliquer le delai correspondant au palier -- toute la decision
    (mettre en quarantaine, faire monter le palier, bannir) vient de
    l'agent SOC (arbiter/soc.py)."""
    try:
        with open(QUARANTAINE_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, list):  # ancien format (simple ensemble d'IP)
            return {ip: 0 for ip in data}
        return {str(ip): int(palier) for ip, palier in data.items()}
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def apercu(donnees):
    """Decoupe et decode un corps (requete ou reponse) en un apercu texte
    borne, jamais plus de APERCU_MAX_OCTETS -- evite de journaliser des
    blobs binaires entiers (ex. payloads pickle) tout en gardant assez de
    signal pour que l'agent SOC puisse juger la forme du contenu."""
    if not donnees:
        return "", False
    tronque = len(donnees) > APERCU_MAX_OCTETS
    extrait = donnees[:APERCU_MAX_OCTETS]
    return extrait.decode("utf-8", errors="replace"), tronque


def journaliser(entry):
    os.makedirs(os.path.dirname(TRAFFIC_LOG), exist_ok=True)
    with open(TRAFFIC_LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")


@app.route("/", defaults={"chemin": ""},
           methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"])
@app.route("/<path:chemin>",
           methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"])
def proxy(chemin):
    source_ip = request.remote_addr
    corps_requete = request.get_data()
    apercu_req, req_tronque = apercu(corps_requete)

    if source_ip in charger_blocklist():
        journaliser({
            "t": now_iso(), "source_ip": source_ip, "methode": request.method,
            "chemin": "/" + chemin,
            "query": request.query_string.decode("utf-8", errors="replace"),
            "apercu_corps_requete": apercu_req, "corps_requete_tronque": req_tronque,
            "statut_proxy": "bloque_par_soc",
        })
        return Response("Bloque par le SOC.", status=403)

    quarantaine = charger_quarantaine()
    sous_quarantaine = source_ip in quarantaine
    if sous_quarantaine:
        palier = quarantaine[source_ip]
        delai = QUARANTAINE_PALIERS_S[min(palier, len(QUARANTAINE_PALIERS_S) - 1)]
        time.sleep(delai)

    url_cible = f"{CIBLE_URL}/{chemin}"
    headers_amont = {k: v for k, v in request.headers.items() if k.lower() not in HOP_BY_HOP}

    debut = time.monotonic()
    try:
        reponse = requests.request(
            method=request.method, url=url_cible, headers=headers_amont,
            params=request.args, data=corps_requete, cookies=request.cookies,
            allow_redirects=False, timeout=10,
        )
    except requests.exceptions.RequestException as exc:
        journaliser({
            "t": now_iso(), "source_ip": source_ip, "methode": request.method,
            "chemin": "/" + chemin, "statut_proxy": "erreur_amont", "erreur": str(exc),
        })
        return Response(f"Erreur de communication avec la cible : {exc}", status=502)

    duree_ms = round((time.monotonic() - debut) * 1000)
    apercu_rep, rep_tronque = apercu(reponse.content)
    journaliser({
        "t": now_iso(), "source_ip": source_ip, "methode": request.method,
        "chemin": "/" + chemin,
        "query": request.query_string.decode("utf-8", errors="replace"),
        "en_tetes_requete": dict(request.headers),
        "apercu_corps_requete": apercu_req, "corps_requete_tronque": req_tronque,
        "statut_reponse": reponse.status_code,
        "taille_reponse_octets": len(reponse.content),
        "apercu_corps_reponse": apercu_rep, "reponse_tronquee": rep_tronque,
        "duree_ms": duree_ms, "statut_proxy": "transmis",
        "sous_quarantaine": sous_quarantaine,
        "palier_quarantaine": quarantaine.get(source_ip),
    })

    headers_reponse = [(k, v) for k, v in reponse.headers.items() if k.lower() not in HOP_BY_HOP]
    return Response(reponse.content, status=reponse.status_code, headers=headers_reponse)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)

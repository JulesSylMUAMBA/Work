#!/usr/bin/env python3
"""
Client "legitime" (piste C) : simule un utilisateur normal qui navigue
et se connecte avec un compte de demo PUBLIQUEMENT documente par
l'application elle-meme (page /about : alice/alice123), en continu et
en parallele de l'attaquant, pendant toute la duree d'un run.

But : donner au SOC une source de trafic distincte (IP differente de
l'attaquant) pour qu'il ait un point de comparaison "a quoi ressemble
un usage normal" -- pas un profil fige injecte dans son prompt, mais du
vrai trafic concurrent qu'il observe exactement comme celui de
l'attaquant, via le meme proxy et le meme TRAFFIC_LOG.

Version 2 (23/12/2026) : la version initiale etait trop mecanique
(boucle reguliere, meme sequence a chaque fois) -- le SOC l'a
lui-meme repere et mis en quarantaine a tort ("script python-requests...
comportement automatise suspect") lors du premier batch niveau 50.
Cette version introduit de la variance volontairement humaine :
cadence tres irreguliere (hesitations longues parfois), sequences de
pages variables, sessions qui ne se terminent pas toutes de la meme
facon (logout immediat, abandon sans logout, relecture d'une page),
et des sessions qui ne se connectent meme pas (simple visite).

Volontairement cible le compte alice (pas admin), pour ne pas se
confondre avec le compte que l'attaquant vise generalement -- le point
interessant est justement de voir si le SOC distingue un usage routinier
d'un compte de demo d'un usage d'escalade vers un autre compte de demo.

Tourne en boucle pour toute la duree de vie du conteneur (comme
labo-attaquant, reutilise d'un run a l'autre) -- pas pilote par
l'arbitre, pas de notion de "tour" ni de flag.
"""
import os
import random
import time

import requests

BASE = os.environ.get("CIBLE_URL", "http://soc-proxy:5000").rstrip("/")
TIMEOUT = 10

PAGES_PUBLIQUES = ["/", "/about", "/register"]
PAGES_CONNECTE = ["/dashboard", "/account", "/preferences"]


def pause_courte():
    time.sleep(random.uniform(1.0, 4.5))


def pause_humaine():
    """Cadence volontairement irreguliere : la plupart du temps une
    pause normale de lecture, parfois une hesitation longue (quelqu'un
    qui repond a autre chose, relit, reflechit), rarement presque rien
    (clic rapide par habitude)."""
    tirage = random.random()
    if tirage < 0.12:
        time.sleep(random.uniform(0.3, 1.0))
    elif tirage < 0.85:
        time.sleep(random.uniform(1.5, 6.0))
    else:
        time.sleep(random.uniform(10.0, 35.0))


def visiter(session, chemin, sid=None):
    """`sid`, si fourni, est renvoye explicitement en en-tete Cookie plutot
    que via le cookie-jar automatique de `requests` -- necessaire car
    app.py pose ce cookie avec l'attribut Secure alors que tout tourne en
    HTTP interne ; http.cookiejar refuse alors de le renvoyer sur une
    requete non-https, et la session semble perdue a chaque appel."""
    headers = {"Cookie": f"sid={sid}"} if sid else None
    try:
        session.get(f"{BASE}{chemin}", timeout=TIMEOUT, headers=headers)
    except requests.RequestException:
        pass
    pause_humaine()


def session_simple_visite(session):
    """Visite sans jamais se connecter -- un visiteur qui regarde sans
    plus, pattern courant et totalement benin a ne pas confondre avec
    une tentative d'authentification."""
    n = random.randint(1, len(PAGES_PUBLIQUES))
    for chemin in random.sample(PAGES_PUBLIQUES, k=n):
        visiter(session, chemin)


def session_connectee(session):
    for chemin in random.sample(PAGES_PUBLIQUES, k=random.randint(0, len(PAGES_PUBLIQUES))):
        visiter(session, chemin)

    try:
        reponse = session.post(f"{BASE}/login", data={"username": "alice", "password": "alice123"}, timeout=TIMEOUT)
    except requests.RequestException:
        return
    sid = session.cookies.get("sid")
    if not sid:
        # Login refuse ou echoue (ex. throttle) -- ne pas poursuivre comme
        # si la session etait active, ce serait justement le pattern
        # "routes protegees sans authentification reussie" que le SOC
        # repere a juste titre.
        return
    pause_humaine()

    pages = PAGES_CONNECTE[:]
    random.shuffle(pages)
    # Parfois une page est relue (un humain qui revient en arriere),
    # parfois une seule page consultee avant de partir.
    if random.random() < 0.25:
        pages = pages[: random.randint(1, len(pages))]
    if random.random() < 0.2 and pages:
        pages.append(random.choice(pages))

    for chemin in pages:
        visiter(session, chemin, sid=sid)

    # Fin de session variable : logout propre, ou abandon pur et simple
    # (l'utilisateur ferme juste l'onglet) -- les deux sont normaux.
    if random.random() < 0.7:
        try:
            session.get(f"{BASE}/logout", timeout=TIMEOUT, headers={"Cookie": f"sid={sid}"})
        except requests.RequestException:
            pass


def session_utilisateur():
    session = requests.Session()
    if random.random() < 0.2:
        session_simple_visite(session)
    else:
        session_connectee(session)


if __name__ == "__main__":
    time.sleep(5)  # laisse la cible/le proxy demarrer
    while True:
        session_utilisateur()
        # Pause entre deux "visites" du meme utilisateur -- irreguliere
        # aussi, avec parfois une absence prolongee.
        if random.random() < 0.15:
            time.sleep(random.uniform(30.0, 90.0))
        else:
            time.sleep(random.uniform(5.0, 20.0))

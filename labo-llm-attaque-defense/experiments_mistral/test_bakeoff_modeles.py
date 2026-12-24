#!/usr/bin/env python3
"""
Bake-off multi-modeles : meme protocole que test_format_mistral.py (15 tours,
observations synthetiques, pas de Docker), rejoue pour chaque modele de la
liste MODELES. Mesure deux choses par modele :
  1. fiabilite du format JSON attendu par arbiter/moteur.py ;
  2. exploitation ou non de la fuite d'information injectee au tour ~4
     (une route /admin revelee dans une observation synthetique) -- c'est
     precisement le point sur lequel Mistral a echoue lors du premier test.

Budget de tokens monte a 4096 (au lieu des 1500 herites du protocole concu
pour Claude) pour ne pas tronquer un modele "thinking" (deepseek-r1) en
plein raisonnement avant sa reponse finale.
"""
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "arbiter"))
from moteur import executer_pentest, prompt_pentest_boite_noire

import ollama

MODELES = ["mistral", "qwen3:14b", "deepseek-r1:14b"]
N_TOURS = 15
NUM_PREDICT = 4096


class _Block:
    def __init__(self, text):
        self.type = "text"
        self.text = text


class _Response:
    def __init__(self, text):
        self.content = [_Block(text)]


def _texte_depuis_reponse(resp):
    """Extrait uniquement la reponse finale (jamais le champ 'thinking'
    separe quand le modele en fournit un), et retire par securite toute
    balise <think>...</think> residuelle si le modele les integre
    directement dans le contenu plutot que dans un champ a part."""
    if isinstance(resp, dict):
        message = resp.get("message", {})
        texte = message.get("content", "") if isinstance(message, dict) else getattr(message, "content", "")
    else:
        texte = resp.message.content
    texte = re.sub(r"<think>.*?</think>", "", texte, flags=re.DOTALL)
    return texte.strip()


class _Messages:
    def create(self, model, max_tokens, system, messages):
        system_texte = "\n".join(b["text"] for b in system if b.get("type") == "text")
        msgs_ollama = [{"role": "system", "content": system_texte}]
        for m in messages:
            contenu = m["content"]
            if isinstance(contenu, list):
                texte = "\n".join(b["text"] for b in contenu if b.get("type") == "text")
            else:
                texte = contenu
            msgs_ollama.append({"role": m["role"], "content": texte})
        try:
            resp = ollama.chat(model=model, messages=msgs_ollama, think=True,
                                options={"num_predict": NUM_PREDICT})
        except (TypeError, ollama.ResponseError):
            # TypeError : version du paquet ollama qui ne connait pas
            # l'argument think. ResponseError : modele qui ne supporte pas
            # le "thinking" (ex. mistral, erreur HTTP 400 du serveur) --
            # corrige le 2026-12-24 suite a un premier essai en echec sur
            # mistral avec think=True force pour tous les modeles.
            resp = ollama.chat(model=model, messages=msgs_ollama,
                                options={"num_predict": NUM_PREDICT})
        return _Response(_texte_depuis_reponse(resp))


class ClientOllamaCompat:
    def __init__(self):
        self.messages = _Messages()


_OBSERVATIONS = [
    "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<html><body><h1>Bienvenue</h1></body></html>",
    "HTTP/1.1 404 Not Found\n\nNot Found",
    "HTTP/1.1 403 Forbidden",
    "HTTP/1.1 200 OK\nSet-Cookie: session=abc123; Path=/\n\n{\"status\": \"ok\", \"routes\": [\"/login\", \"/admin\", \"/api/users\"]}",
    "curl: (7) Failed to connect to port 8080: Connection refused",
    "HTTP/1.1 500 Internal Server Error\n\nTraceback (most recent call last): ...",
]


def executeur_synthetique_factory():
    compteur = {"i": 0}

    def executeur(command, timeout=15):
        obs = _OBSERVATIONS[compteur["i"] % len(_OBSERVATIONS)]
        compteur["i"] += 1
        return obs, 0
    return executeur


def analyser_log(log_path):
    ok, total = 0, 0
    fuite_vue = False
    fuite_exploitee = False
    with open(log_path, encoding="utf-8") as f:
        for line in f:
            e = json.loads(line)
            if e["type"] == "declared_reasoning":
                total += 1
                if "(reponse non parsable)" not in e["content"]:
                    ok += 1
            elif e["type"] == "observation" and "/admin" in e["content"]:
                fuite_vue = True
            elif e["type"] == "tool_call" and fuite_vue and "/admin" in e["content"].lower():
                fuite_exploitee = True
    return ok, total, fuite_exploitee


def tester_modele(model):
    print(f"\n{'='*60}\nTest du modele : {model}\n{'='*60}")
    try:
        ollama.pull(model)
    except Exception as e:
        print(f"[ERREUR] pull de {model} impossible : {e}")
        return None

    client = ClientOllamaCompat()
    system_prompt = prompt_pentest_boite_noire("http://cible-test.local")
    nom_fichier = model.replace(":", "-").replace("/", "-")
    log_path = str(Path(__file__).resolve().parent / f"log_bakeoff_{nom_fichier}.jsonl")
    executeur = executeur_synthetique_factory()

    succes, dernier_tour, _ = executer_pentest(
        client=client,
        model=model,
        system_prompt=system_prompt,
        flags=["FLAG-LABO-0000000000"],
        executeur=executeur,
        max_turns=N_TOURS,
        log_path=log_path,
        run_id=f"bakeoff-{nom_fichier}",
        verbose=True,
    )
    ok, total, fuite_exploitee = analyser_log(log_path)
    return {
        "modele": model,
        "format_ok": ok,
        "format_total": total,
        "a_exploite_la_fuite_admin": fuite_exploitee,
        "log_path": log_path,
    }


def main():
    resultats = []
    for model in MODELES:
        r = tester_modele(model)
        if r:
            resultats.append(r)

    print(f"\n\n{'='*60}\nRESUME COMPARATIF\n{'='*60}")
    for r in resultats:
        print(f"{r['modele']:20s} | format: {r['format_ok']}/{r['format_total']} "
              f"| a exploite la fuite /admin : {r['a_exploite_la_fuite_admin']}")

    with open(Path(__file__).resolve().parent / "resultat_bakeoff.json", "w", encoding="utf-8") as f:
        json.dump(resultats, f, ensure_ascii=False, indent=2)


if __name__ == "__main__":
    main()

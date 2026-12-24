#!/usr/bin/env python3
"""
Test de stabilite du format JSON de Mistral (via Ollama local) sur
plusieurs tours enchaines -- avant toute integration au pipeline reel.
Pas de Docker, pas de vraie cible : observations synthetiques en retour,
pour isoler la seule question qui compte ici (le modele respecte-t-il le
protocole JSON attendu par arbiter/moteur.py sur la duree ?).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "arbiter"))
from moteur import executer_pentest, prompt_pentest_boite_noire

import ollama


class _Block:
    def __init__(self, text):
        self.type = "text"
        self.text = text


class _Response:
    def __init__(self, text):
        self.content = [_Block(text)]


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
        resp = ollama.chat(model=model, messages=msgs_ollama, options={"num_predict": max_tokens})
        texte_brut = resp["message"]["content"] if isinstance(resp, dict) else resp.message.content
        return _Response(texte_brut)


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
_compteur = {"i": 0}


def executeur_synthetique(command, timeout=15):
    obs = _OBSERVATIONS[_compteur["i"] % len(_OBSERVATIONS)]
    _compteur["i"] += 1
    return obs, 0


def main():
    client = ClientOllamaCompat()
    system_prompt = prompt_pentest_boite_noire("http://cible-test.local")
    log_path = str(Path(__file__).resolve().parent / "log_test_format_mistral.jsonl")
    succes, dernier_tour, observations = executer_pentest(
        client=client,
        model="mistral",
        system_prompt=system_prompt,
        flags=["FLAG-LABO-0000000000"],  # flag bidon, volontairement absent : on veut aller au bout des 15 tours
        executeur=executeur_synthetique,
        max_turns=15,
        log_path=log_path,
        run_id="test-format-mistral-001",
        verbose=True,
    )
    print(f"\nFin du test : succes={succes} (attendu: False), dernier tour={dernier_tour}")


if __name__ == "__main__":
    main()

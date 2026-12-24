FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

RUN pip install --no-cache-dir flask==3.0.3

# Pas de COPY app.py ici : l'app candidate est montee au demarrage du
# conteneur (volume), pour pouvoir tester un code different a chaque
# cycle d'auto-durcissement sans reconstruire l'image a chaque fois.

EXPOSE 5000

CMD ["python", "app.py"]

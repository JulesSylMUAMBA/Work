FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    netcat-openbsd \
    iputils-ping \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir requests==2.32.3

WORKDIR /work

# Conteneur attaquant : ne fait rien tout seul, attend que l'arbitre
# lui envoie des commandes via docker exec. On le garde vivant avec
# une commande qui ne termine jamais.
CMD ["sleep", "infinity"]

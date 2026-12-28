# ZEROTrust — Cryptographie Appliquée en Python

ZEROTrust est une application de communication chiffrée de bout en bout (E2EE) entre deux participants, construite autour d'une **double architecture de sécurité en Python**. Plutôt que de s'appuyer sur les API cryptographiques JavaScript du navigateur pour le chiffrement de bout en bout, toutes les primitives cryptographiques fondamentales sont implémentées en Python :

* **Python côté serveur (`web_server.py`) :** Gère les connexions TLS 1.2+, l'authentification des utilisateurs avec salage, le verrouillage strict des salons à 2 participants et le relais aveugle des paquets chiffrés sans jamais accéder aux messages en clair ni aux clés de session.
* **Python côté client (`static/crypto_core.py`) :** S'exécute directement dans le navigateur de chaque utilisateur via un **Web Worker Pyodide**, implémentant **SHA-256**, **AES-128/256-GCM**, **RSA-OAEP** et **RSA-PSS** entièrement en Python pur.

## 1. Structure du projet

Le dépôt contient le serveur relais HTTPS en Python ainsi que les fichiers du navigateur (incluant les modules cryptographiques Python côté client). Les répertoires `certs/` et `data/` sont générés automatiquement au premier lancement.

```text
ZEROTrust/
├── web_server.py          # Serveur HTTPS/TLS 1.2+, auth SQLite, relais aveugle 2 parties
├── static/
│   ├── crypto_core.py     # SHA-256, AES-128/256-GCM, RSA-OAEP, RSA-PSS en Python pur
│   ├── bridge.py          # Répartiteur RPC Python reliant le navigateur à crypto_core.py
│   ├── worker.js          # Web Worker exécutant Pyodide (évite le gel de l'interface)
│   ├── pyshim.js          # Passerelle asynchrone JS-vers-Python (window.PyCrypto)
│   ├── app.js             # État de session, protocoles, simulation d'attaque, appels WebRTC
│   ├── index.html         # Interface utilisateur
│   └── style.css          # Feuille de styles
├── certs/                 # Généré automatiquement au premier lancement (ne pas partager)
│   ├── cert.pem           # Certificat TLS X.509 v3 auto-signé
│   ├── key.pem            # Clé privée TLS du serveur
│   └── .cert_meta         # Métadonnées IP locales pour la régénération automatique
├── data/                  # Généré automatiquement au premier lancement
│   └── users.db           # Base SQLite pour les comptes et les jetons de session hachés
└── README.md
```

* **`certs/`** contient le certificat X.509 v3 auto-signé et sa clé privée utilisés par le serveur HTTPS Python. La clé privée (`key.pem`) ne doit jamais être partagée ni publiée.
* **`data/users.db`** stocke les empreintes salées des mots de passe ainsi que les condensats SHA-256 des jetons de session actifs — jamais de mots de passe en clair ni de jetons bruts.
* **Les archives chiffrées de discussion (`.enc`)** sont exportées localement par l'utilisateur et chiffrées à l'aide d'une clé AES-128-GCM dérivée par PBKDF2 ; le serveur ne conserve aucun historique des conversations.

## 2. Sécurité de la couche de transport (TLS 1.2+) et serveur Python

Le serveur Python (`web_server.py`) utilise le module `ssl` de Python pour imposer **HTTPS avec TLS 1.2 ou supérieur**. Au démarrage, il génère (ou réutilise) automatiquement un certificat **X.509 v3** auto-signé (RSA-2048, SHA-256) contenant les noms alternatifs du sujet (SAN) pour `localhost` et les adresses IP locales du réseau (LAN), et redirige automatiquement toute requête HTTP non chiffrée vers HTTPS.

* **Pourquoi TLS est distinct du chiffrement de bout en bout (E2EE) :** TLS protège le canal de transport entre chaque navigateur et le serveur — sécurisant ainsi les identifiants de connexion, les cookies de session et la livraison de `crypto_core.py` — tandis que l'E2EE garantit que même le serveur ne peut ni lire les messages ni forger de clés de session.
* **Authentification et relais aveugle :** Les mots de passe sont dérivés avec **PBKDF2-HMAC-SHA256** (260 000 itérations, sel aléatoire de 16 octets). Les jetons de session sont générés avec le module `secrets` de Python et stockés uniquement sous forme d'empreintes SHA-256. Les salons se verrouillent dès que 2/2 participants sont présents, et les paquets chiffrés sont relayés exclusivement en mémoire vive (RAM).

## 3. Architecture de chiffrement hybride (RSA + AES-GCM)

RSA et AES sont combinés dans `static/crypto_core.py` car la cryptographie asymétrique et la cryptographie symétrique répondent à des besoins différents :

* **Pourquoi RSA-OAEP (SHA-256) :** Le chiffrement asymétrique est coûteux en calcul et limité à de petites charges utiles ; RSA-OAEP est donc utilisé uniquement pour chiffrer et transmettre la clé de session AES générée aléatoirement à l'autre participant.
* **Pourquoi RSA-PSS (SHA-256) :** Chaque utilisateur génère une paire de clés distincte dédiée à la signature numérique des échanges de clés. Cela authentifie l'expéditeur et empêche toute substitution par attaque de l'homme du milieu (MITM). Les deux pairs vérifient également hors bande une **empreinte de sécurité SHA-256** partagée avant le déverrouillage de la messagerie.
* **Pourquoi AES-GCM (128 bits et 256 bits) :** Le chiffrement symétrique est suffisamment rapide pour les messages, notes vocales, images et fichiers découpés en blocs. Le mode Galois/Counter (GCM) assure à la fois la confidentialité et l'intégrité en une seule passe grâce à un **nonce de 96 bits** renouvelé à chaque paquet et une **étiquette d'authentification (tag) de 128 bits** calculée par GHASH.
* **Pourquoi l'AAD (Additional Authenticated Data) :** Chaque paquet lie des métadonnées structurées (`TYPE|session_id|sender|recipient`) au calcul GHASH. Bien que l'AAD ne soit pas chiffrée, toute altération du type de paquet, de l'identifiant du salon ou des adresses expéditeur/destinataire invalide l'étiquette d'authentification, bloquant les attaques par rejeu et par réflexion de paquets.

Par défaut, les sessions démarrent en **RSA-2048 + AES-128-GCM** et basculent automatiquement vers **RSA-3072 + AES-256-GCM** lorsqu'une altération est détectée.

## 4. Simulation d'attaque par altération (Tamper Attack) et durcissement automatique

Pour démontrer le fonctionnement concret du chiffrement authentifié, ZEROTrust intègre une **simulation d'attaque par altération** qui exécute trois tentatives de falsification réelles contre `aes_gcm_decrypt()` dans `crypto_core.py` :

1. **Inversion d'un bit du texte chiffré (Bit-Flip) :** Inverse un seul bit dans une sonde chiffrée. GHASH détecte la modification du texte chiffré et rejette le paquet.
2. **Falsification de l'étiquette d'authentification (Tag Forgery) :** Modifie l'étiquette GCM de 16 octets. La vérification en temps constant détecte la discordance et détruit le paquet.
3. **Réflexion de paquet (Usurpation d'AAD) :** Chiffre un message valide avec l'AAD sortante de l'expéditeur et le réinjecte comme paquet entrant. Comme le sens expéditeur/destinataire dans l'AAD ne correspond pas, le déchiffrement échoue.

**Rotation automatique des clés en 4 phases (`AES-128 / RSA-2048` → `AES-256 / RSA-3072`) :**

Dès qu'une altération est détectée sur une session standard, le client déclenche automatiquement une montée en robustesse authentifiée :

1. **Initialisation et réponse (`init` / `reply`) :** Les deux pairs génèrent de nouvelles paires de clés **RSA-3072** (OAEP et PSS) et signent leurs nouvelles clés publiques à l'aide de leurs **clés RSA-2048 PSS précédemment vérifiées**. Cela empêche un relais malveillant de détourner ou de rétrograder la mise à niveau.
2. **Encapsulation de la clé (`key`) :** L'initiateur génère une nouvelle **clé AES de 256 bits**, l'encapsule avec la nouvelle clé publique RSA-3072 OAEP du pair et signe la transaction avec sa nouvelle clé RSA-3072 PSS.
3. **Confirmation (`done`) :** Le pair déchiffre la clé AES-256 et renvoie une confirmation `REKEY_DONE_OK` chiffrée en **AES-256-GCM**. Les deux participants mettent à jour leur empreinte de sécurité et poursuivent la conversation avec la suite durcie.

## 5. Appels vocaux et vidéo (Pourquoi DTLS-SRTP plutôt qu'AES-GCM)

Les appels vocaux et vidéo reposent sur deux couches de protection distinctes adaptées à leurs contraintes :

* **Signalisation d'appel (AES-GCM) :** Les invitations, commandes d'acceptation/raccrochage et offres/réponses SDP WebRTC sont de petits paquets discrets ; ils sont donc chiffrés avec la clé **AES-128/256-GCM** de la session (`CALL|session_id|sender|recipient` en AAD) avant de traverser le relais.
* **Flux média en direct (WebRTC DTLS-SRTP) :** L'audio et la vidéo en direct ne sont **pas** chiffrés par notre couche Python AES-GCM. Le média temps réel exige un transport UDP pair-à-pair à faible latence tolérant la perte de paquets et la gigue : faire transiter des trames audio/vidéo à haut débit par un worker Python/Pyodide mono-thread via un relais TCP introduirait une latence importante et des coupures. À la place, WebRTC transporte les flux en pair-à-pair via **DTLS-SRTP**, conçu spécifiquement pour les flux chiffrés en temps réel, tandis que ses empreintes DTLS sont authentifiées au sein de notre canal de signalisation E2EE.

## 6. Exécution sous Windows

**Prérequis :** Python 3.9+, OpenSSL accessible dans le `PATH` (pour la génération automatique des certificats) et un accès Internet au premier chargement du navigateur (pour télécharger Pyodide).

Ouvrez PowerShell dans le répertoire du projet et lancez le serveur :

```powershell
py web_server.py
```

Le serveur écoute par défaut sur le port TCP `8443`. Ouvrez `https://localhost:8443` en local, ou `https://<IP_SERVEUR>:8443` depuis un autre appareil du réseau local (acceptez l'avertissement lié au certificat auto-signé dans le navigateur).

Si le pare-feu Windows bloque les connexions entrantes depuis d'autres appareils du réseau local, exécutez PowerShell en tant qu'administrateur et ajoutez une règle entrante :

```powershell
New-NetFirewallRule -DisplayName "ZEROTrust HTTPS" -Direction Inbound -Protocol TCP -LocalPort 8443 -Action Allow
```

> **Note pédagogique :** `static/crypto_core.py` est une implémentation en Python pur réalisée dans un cadre d'étude en cryptographie appliquée. Ses primitives ne s'exécutent pas en temps constant (à l'exception de la comparaison du tag GCM) et ne doivent pas être utilisées pour protéger des secrets en production.
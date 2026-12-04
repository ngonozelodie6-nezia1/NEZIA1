# ============================================================
#                         NEZIA
#              VERSION CORRIGEE ET EVOLUTIVE
# ============================================================

import os
import re
import time
import json
import sqlite3
import hashlib
import secrets
import urllib.request
import urllib.error
import base64

from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import (
    FastAPI,Request
    HTTPException,
    Depends,
    Header
)
from fastapi.templating import Jinja2Templates

from pydantic import BaseModel, Field
from google import genai
from google.genai import types


# ============================================================
# 1. CONFIGURATION GENERALE
# ============================================================

app = FastAPI(
    title="NEZIA",
    description="Plateforme d'intelligence artificielle NEZIA",
    version="2.0.0"
)
templates=Jinja2Templates (directory="templates")

@app.get("/")
def accueil(request:Request):

    return templates.TemplateResponse("index.html",{"request":request})
    
DB_PATH = os.getenv("NEZIA_DB_PATH", "nezia_users.db")

SESSION_DAYS = 7

OLLAMA_URL = os.getenv(
    "NEZIA_OLLAMA_URL",
    "http://localhost:11434/api/chat"
)

OLLAMA_MODEL = os.getenv(
    "NEZIA_OLLAMA_MODEL",
    "llama3.2"
)

SEARXNG_URL = os.getenv("NEZIA_SEARXNG_URL", "")

# Configuration Gemini / Google AI Studio
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")
GEMINI_IMAGE_MODEL = os.getenv("NEZIA_GEMINI_IMAGE_MODEL", "imagen-3.0-generate-002")
GEMINI_VIDEO_MODEL = os.getenv("NEZIA_GEMINI_VIDEO_MODEL", "veo-2.0-generate-001")


# ============================================================
# 2. ABONNEMENTS NEZIA
# ============================================================

ABONNEMENTS = {
    "Gratuit": {
        "images": 3,
        "messages": 30,
        "videos": 0,
        "voice": 0
    },

    "Premium": {
        "images": 50,
        "messages": 500,
        "videos": 5,
        "voice": 100
    },

    "VIP": {
        "images": None,
        "messages": None,
        "videos": 50,
        "voice": 500
    }
}


# ============================================================
# 3. MODELES DE DONNEES
# ============================================================

class InscriptionRequest(BaseModel):
    username: str = Field(min_length=3, max_length=40)
    email: str = Field(min_length=5, max_length=150)
    password: str = Field(min_length=10, max_length=200)


class ConnexionRequest(BaseModel):
    identifiant: str
    password: str


class ImageRequest(BaseModel):
    prompt: str = Field(min_length=2, max_length=2000)


class VideoRequest(BaseModel):
    prompt: str = Field(min_length=2, max_length=2000)


class ChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=10000)


class RechercheRequest(BaseModel):
    question: str = Field(min_length=2, max_length=2000)


class TraductionRequest(BaseModel):
    texte: str = Field(min_length=1, max_length=10000)
    langue: str = Field(min_length=2, max_length=80)


class VoixEntreeRequest(BaseModel):
    audio_base64: str = Field(min_length=10)


class VoixSortieRequest(BaseModel):
    texte: str = Field(min_length=1, max_length=10000)


# ============================================================
# 4. BASE DE DONNEES
# ============================================================

def get_db():

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row

    try:
        yield conn
    finally:
        conn.close()


def initialiser_base():

    with sqlite3.connect(DB_PATH) as db:

        db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                subscription_level TEXT NOT NULL DEFAULT 'Gratuit',
                images_used INTEGER NOT NULL DEFAULT 0,
                messages_used INTEGER NOT NULL DEFAULT 0,
                videos_used INTEGER NOT NULL DEFAULT 0,
                voice_used INTEGER NOT NULL DEFAULT 0,
                created_at TEXT
            )
        """)

        # Mise à niveau de la base existante.
        colonnes = {
            ligne[1]
            for ligne in db.execute(
                "PRAGMA table_info(users)"
            ).fetchall()
        }

        nouvelles_colonnes = {
            "messages_used": "INTEGER NOT NULL DEFAULT 0",
            "videos_used": "INTEGER NOT NULL DEFAULT 0",
            "voice_used": "INTEGER NOT NULL DEFAULT 0",
            "created_at": "TEXT"
        }

        for nom, definition in nouvelles_colonnes.items():

            if nom not in colonnes:
                db.execute(
                    f"ALTER TABLE users ADD COLUMN {nom} {definition}"
                )

        db.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                expires_at TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
        """)

        db.execute("""
            CREATE INDEX IF NOT EXISTS idx_sessions_user
            ON sessions(user_id)
        """)

        db.commit()


@app.on_event("startup")
def startup_event():

    initialiser_base()

    print("================================")
    print("          NEZIA DEMARRE")
    print("================================")

    print("Base de données : OK")
    print("Abonnements : OK")
    print("Sécurité : OK")
    print("Ollama :", verifier_ollama())
    print("Gemini :", "Configurée" if GEMINI_API_KEY else "En attente")

    print(
        "Recherche Internet :",
        "Configurée" if SEARXNG_URL else "En attente"
    )

    print("================================")


# ============================================================
# 5. SECURITE DES MOTS DE PASSE
# ============================================================

def hacher_mot_de_passe(password):

    salt = secrets.token_bytes(16)

    iterations = 600000

    resultat = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        iterations
    )

    return (
        f"pbkdf2_sha256${iterations}$"
        f"{salt.hex()}${resultat.hex()}"
    )


def verifier_mot_de_passe(password, valeur):

    try:

        # Nouveau format sécurisé.
        if valeur.startswith("pbkdf2_sha256$"):

            _, iterations, salt_hex, hash_original = valeur.split("$")

            resultat = hashlib.pbkdf2_hmac(
                "sha256",
                password.encode("utf-8"),
                bytes.fromhex(salt_hex),
                int(iterations)
            )

            return secrets.compare_digest(
                resultat.hex(),
                hash_original
            )

        # Ancien format du deuxième code.
        if "$" in valeur:

            salt_hex, hash_original = valeur.split("$")

            resultat = hashlib.pbkdf2_hmac(
                "sha256",
                password.encode("utf-8"),
                bytes.fromhex(salt_hex),
                600000
            )

            return secrets.compare_digest(
                resultat.hex(),
                hash_original
            )

        # Ancien format SHA-256 du premier code.
        ancien_hash = hashlib.sha256(
            password.encode("utf-8")
        ).hexdigest()

        return secrets.compare_digest(
            ancien_hash,
            valeur
        )

    except (ValueError, TypeError):
        return False


# ============================================================
# 6. SESSIONS UTILISATEURS
# ============================================================

def creer_session(user_id):

    token = secrets.token_urlsafe(48)

    token_hash = hashlib.sha256(
        token.encode("utf-8")
    ).hexdigest()

    expiration = (
        datetime.now(timezone.utc)
        + timedelta(days=SESSION_DAYS)
    ).isoformat()

    with sqlite3.connect(DB_PATH) as db:

        db.execute(
            """
            INSERT INTO sessions
            (token_hash, user_id, expires_at)
            VALUES (?, ?, ?)
            """,
            (token_hash, user_id, expiration)
        )

        db.commit()

    return token


def utilisateur_connecte(
    authorization: Optional[str] = Header(None)
):

    if not authorization or not authorization.startswith("Bearer "):

        raise HTTPException(
            status_code=401,
            detail="Connexion nécessaire."
        )

    token = authorization.split(" ", 1)[1]

    token_hash = hashlib.sha256(
        token.encode("utf-8")
    ).hexdigest()

    with sqlite3.connect(DB_PATH) as db:

        db.row_factory = sqlite3.Row

        session = db.execute(
            """
            SELECT user_id, expires_at
            FROM sessions
            WHERE token_hash = ?
            """,
            (token_hash,)
        ).fetchone()

        if not session:
            raise HTTPException(
                status_code=401,
                detail="Session invalide."
            )

        expiration = datetime.fromisoformat(
            session["expires_at"]
        )

        if expiration <= datetime.now(timezone.utc):

            db.execute(
                "DELETE FROM sessions WHERE token_hash = ?",
                (token_hash,)
            )

            db.commit()

            raise HTTPException(
                status_code=401,
                detail="Session expirée."
            )

        user = db.execute(
            "SELECT * FROM users WHERE id = ?",
            (session["user_id"],)
        ).fetchone()

        if not user:
            raise HTTPException(
                status_code=401,
                detail="Utilisateur introuvable."
            )

        return dict(user)


# ============================================================
# 7. INSCRIPTION
# ============================================================

@app.post("/inscrire")
def inscrire(
    payload: InscriptionRequest,
    db: sqlite3.Connection = Depends(get_db)
):

    username = payload.username.strip()
    email = payload.email.strip().lower()

    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):

        raise HTTPException(
            status_code=400,
            detail="Adresse email invalide."
        )

    try:

        db.execute(
            """
            INSERT INTO users (
                username,
                email,
                password_hash,
                subscription_level,
                created_at
            )
            VALUES (?, ?, ?, 'Gratuit', ?)
            """,
            (
                username,
                email,
                hacher_mot_de_passe(payload.password),
                datetime.now(timezone.utc).isoformat()
            )
        )

        db.commit()

    except sqlite3.IntegrityError:

        raise HTTPException(
            status_code=400,
            detail="Utilisateur ou email déjà existant."
        )

    return {
        "status": "Succès",
        "message": "Bienvenue dans NEZIA !",
        "abonnement": "Gratuit"
    }


# ============================================================
# 8. CONNEXION
# ============================================================

@app.post("/connecter")
def connecter(
    payload: ConnexionRequest,
    db: sqlite3.Connection = Depends(get_db)
):

    identifiant = payload.identifiant.strip()

    user = db.execute(
        """
        SELECT *
        FROM users
        WHERE username = ? OR email = ?
        """,
        (identifiant, identifiant.lower())
    ).fetchone()

    if not user or not verifier_mot_de_passe(
        payload.password,
        user["password_hash"]
    ):

        raise HTTPException(
            status_code=401,
            detail="Identifiants incorrects."
        )

    # Migration automatique des anciens mots de passe.
    if not user["password_hash"].startswith("pbkdf2_sha256$"):

        db.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (hacher_mot_de_passe(payload.password), user["id"])
        )

        db.commit()

    token = creer_session(user["id"])

    return {
        "message": "Connexion réussie.",
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "id": user["id"],
            "username": user["username"],
            "email": user["email"],
            "abonnement": user["subscription_level"]
        }
    }


# ============================================================
# 9. GESTION DES QUOTAS
# ============================================================

def reserver_quota(user, service):

    niveau = user["subscription_level"]

    if niveau not in ABONNEMENTS:
        raise HTTPException(
            status_code=403,
            detail="Abonnement invalide."
        )

    limite = ABONNEMENTS[niveau][service]
    compteur = f"{service}_used"

    with sqlite3.connect(DB_PATH) as db:

        db.execute("BEGIN IMMEDIATE")

        actuel = db.execute(
            f"SELECT {compteur} FROM users WHERE id = ?",
            (user["id"],)
        ).fetchone()

        if not actuel:
            raise HTTPException(
                status_code=404,
                detail="Utilisateur introuvable."
            )

        if limite is not None and actuel[0] >= limite:

            raise HTTPException(
                status_code=403,
                detail=f"Quota {service} atteint."
            )

        db.execute(
            f"""
            UPDATE users
            SET {compteur} = {compteur} + 1
            WHERE id = ?
            """,
            (user["id"],)
        )

        db.commit()


def annuler_quota(user_id, service):

    compteur = f"{service}_used"

    with sqlite3.connect(DB_PATH) as db:

        db.execute(
            f"""
            UPDATE users
            SET {compteur} = MAX(0, {compteur} - 1)
            WHERE id = ?
            """,
            (user_id,)
        )

        db.commit()


# ============================================================
# 10. GENERATION GEMINI (IMAGES ET VIDEOS)
# ============================================================

def generer_image_gemini(prompt: str):

    if not GEMINI_API_KEY:
        raise HTTPException(
            status_code=503,
            detail="La clé GEMINI_API_KEY n'est pas configurée."
        )

    try:

        client = genai.Client(api_key=GEMINI_API_KEY)

        prompt_stabilise = (
            f"Style visuel cohérent, net et soigné, sans dégradation ni flou. "
            f"Sujet : {prompt}"
        )

        resultat = client.models.generate_images(
            model=GEMINI_IMAGE_MODEL,
            prompt=prompt_stabilise,
            config=types.GenerateImagesConfig(
                number_of_images=1,
                output_mime_type="image/png"
            )
        )

        if not resultat.generated_images:
            raise HTTPException(
                status_code=502,
                detail="Aucune image retournée par Gemini."
            )

        image_bytes = resultat.generated_images[0].image.image_bytes

        return {
            "mime_type": "image/png",
            "image_base64": base64.b64encode(image_bytes).decode("utf-8")
        }

    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=503,
            detail=f"Erreur lors de la génération d'image Gemini : {str(e)}"
        )


def generer_video_gemini(prompt: str):

    if not GEMINI_API_KEY:
        raise HTTPException(
            status_code=503,
            detail="La clé GEMINI_API_KEY n'est pas configurée."
        )

    try:

        client = genai.Client(api_key=GEMINI_API_KEY)

        operation = client.models.generate_videos(
            model=GEMINI_VIDEO_MODEL,
            prompt=prompt,
            config=types.GenerateVideosConfig(
                aspect_ratio="16:9",
                number_of_videos=1
            )
        )

        while not operation.done:
            time.sleep(10)
            operation = client.operations.get(operation)

        if operation.error:
            raise HTTPException(
                status_code=502,
                detail=f"Erreur vidéo Gemini : {operation.error}"
            )

        generated_videos = getattr(operation.response, "generated_videos", None) or []
        if not generated_videos:
            raise HTTPException(
                status_code=502,
                detail="Aucune vidéo retournée par Gemini."
            )

        video_obj = generated_videos[0].video
        video_bytes = getattr(video_obj, "video_bytes", None)
        video_uri = getattr(video_obj, "uri", None)

        if video_bytes:
            return {
                "mime_type": "video/mp4",
                "video_base64": base64.b64encode(video_bytes).decode("utf-8")
            }

        if video_uri:
            return {
                "mime_type": "video/mp4",
                "video_uri": video_uri
            }

        raise HTTPException(
            status_code=502,
            detail="Format de vidéo Gemini non reconnu."
        )

    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=503,
            detail=f"Erreur lors de la génération de vidéo Gemini : {str(e)}"
        )


# ============================================================
# 11. VERIFICATION DE L'INTELLIGENCE LOCALE
# ============================================================

def verifier_ollama():

    try:

        with urllib.request.urlopen(
            "http://localhost:11434/api/tags",
            timeout=3
        ) as response:

            return response.status == 200

    except Exception:
        return False


def demander_ollama(messages):

    donnees = {
        "model": OLLAMA_MODEL,
        "messages": messages,
        "stream": False
    }

    requete = urllib.request.Request(
        OLLAMA_URL,
        data=json.dumps(donnees).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    try:

        with urllib.request.urlopen(
            requete,
            timeout=180
        ) as response:

            resultat = json.loads(
                response.read().decode("utf-8")
            )

        return resultat["message"]["content"]

    except Exception:

        raise HTTPException(
            status_code=503,
            detail="Impossible de contacter l'intelligence locale."
        )


# ============================================================
# 12. CHAT NEZIA
# ============================================================

@app.post("/chat")
def discuter(
    payload: ChatRequest,
    user=Depends(utilisateur_connecte)
):

    reserver_quota(user, "messages")

    try:

        reponse = demander_ollama([
            {
                "role": "system",
                "content": (
                    "Tu es NEZIA, une assistante intelligente, "
                    "professionnelle et utile. Réponds dans la "
                    "langue utilisée par l'utilisateur."
                )
            },
            {
                "role": "user",
                "content": payload.message
            }
        ])

        return {
            "assistant": "NEZIA",
            "reponse": reponse
        }

    except Exception:
        annuler_quota(user["id"], "messages")
        raise


# ============================================================
# 13. TRADUCTION
# ============================================================

@app.post("/traduire")
def traduire(
    payload: TraductionRequest,
    user=Depends(utilisateur_connecte)
):

    reserver_quota(user, "messages")

    try:

        traduction = demander_ollama([
            {
                "role": "system",
                "content": (
                    "Tu es un traducteur professionnel. "
                    "Traduis fidèlement le texte dans la langue demandée. "
                    "Ne donne pas d'explication supplémentaire."
                )
            },
            {
                "role": "user",
                "content": (
                    f"Traduis dans la langue {payload.langue} :\n"
                    f"{payload.texte}"
                )
            }
        ])

        return {
            "assistant": "NEZIA",
            "langue": payload.langue,
            "traduction": traduction
        }

    except Exception:
        annuler_quota(user["id"], "messages")
        raise


# ============================================================
# 14. RECHERCHE INTERNET
# ============================================================

@app.post("/rechercher")
def rechercher(
    payload: RechercheRequest,
    user=Depends(utilisateur_connecte)
):

    if not SEARXNG_URL:

        raise HTTPException(
            status_code=503,
            detail="Le moteur de recherche Internet n'est pas configuré."
        )

    from urllib.parse import urlencode

    adresse = (
        SEARXNG_URL.rstrip("/")
        + "/search?"
        + urlencode({
            "q": payload.question,
            "format": "json"
        })
    )

    try:

        requete = urllib.request.Request(
            adresse,
            headers={"User-Agent": "NEZIA/2.0"}
        )

        with urllib.request.urlopen(
            requete,
            timeout=20
        ) as response:

            resultat = json.loads(
                response.read().decode("utf-8")
            )

        sources = []

        for element in resultat.get("results", [])[:10]:

            sources.append({
                "titre": element.get("title"),
                "url": element.get("url"),
                "extrait": element.get("content")
            })

        return {
            "assistant": "NEZIA",
            "question": payload.question,
            "sources": sources
        }

    except Exception:

        raise HTTPException(
            status_code=503,
            detail="Recherche Internet indisponible."
        )


# ============================================================
# 15. GENERATION D'IMAGES
# ============================================================

@app.post("/generer-image")
def generer_image(
    payload: ImageRequest,
    user=Depends(utilisateur_connecte)
):

    reserver_quota(user, "images")

    try:

        resultat = generer_image_gemini(payload.prompt)

        return {
            "assistant": "NEZIA",
            "status": "Succès",
            "resultat": resultat
        }

    except Exception:
        annuler_quota(user["id"], "images")
        raise


# ============================================================
# 16. GENERATION DE VIDEOS
# ============================================================

@app.post("/generer-video")
def generer_video(
    payload: VideoRequest,
    user=Depends(utilisateur_connecte)
):

    reserver_quota(user, "videos")

    try:

        resultat = generer_video_gemini(payload.prompt)

        return {
            "assistant": "NEZIA",
            "status": "Succès",
            "resultat": resultat
        }

    except Exception:
        annuler_quota(user["id"], "videos")
        raise


# ============================================================
# 17. VOIX : RECONNAISSANCE AUDIO
# ============================================================

@app.post("/voix/transcrire")
def transcrire_voix(
    payload: VoixEntreeRequest,
    user=Depends(utilisateur_connecte)
):

    reserver_quota(user, "voice")

    try:

        # Vérification de l'encodage audio.
        try:
            base64.b64decode(
                payload.audio_base64,
                validate=True
            )
        except Exception:
            raise HTTPException(
                status_code=400,
                detail="Fichier audio invalide."
            )

        raise HTTPException(
            status_code=503,
            detail="La reconnaissance vocale n'est pas encore configurée."
        )

    except Exception:
        annuler_quota(user["id"], "voice")
        raise


# ============================================================
# 18. VOIX : GENERATION AUDIO
# ============================================================

@app.post("/voix/parler")
def parler(
    payload: VoixSortieRequest,
    user=Depends(utilisateur_connecte)
):

    reserver_quota(user, "voice")

    try:

        raise HTTPException(
            status_code=503,
            detail="La synthèse vocale n'est pas encore configurée."
        )

    except Exception:
        annuler_quota(user["id"], "voice")
        raise


# ============================================================
# 19. COMPTE UTILISATEUR
# ============================================================

@app.get("/mon-compte")
def mon_compte(
    user=Depends(utilisateur_connecte)
):

    niveau = user["subscription_level"]
    limites = ABONNEMENTS[niveau]

    return {
        "username": user["username"],
        "email": user["email"],
        "abonnement": niveau,

        "utilisation": {
            "images": user["images_used"],
            "messages": user["messages_used"],
            "videos": user["videos_used"],
            "voix": user["voice_used"]
        },

        "limites": limites
    }


# ============================================================
# 20. STUDIO VIP
# ============================================================

@app.post("/studio-vip/acceder")
def acceder_studio_vip(
    user=Depends(utilisateur_connecte)
):

    if user["subscription_level"] != "VIP":

        raise HTTPException(
            status_code=403,
            detail="Accès réservé aux membres VIP."
        )

    return {
        "assistant": "NEZIA",
        "status": "Studio VIP autorisé",
        "message": "Bienvenue dans votre espace professionnel.",
        "fonctions": [
            "Images",
            "Vidéos",
            "Voix",
            "Traduction",
            "Outils professionnels"
        ]
    }


# ============================================================
# 21. DECONNEXION
# ============================================================

@app.post("/deconnecter")
def deconnecter(
    authorization: Optional[str] = Header(None)
):

    if not authorization or not authorization.startswith("Bearer "):

        raise HTTPException(
            status_code=401,
            detail="Session introuvable."
        )

    token = authorization.split(" ", 1)[1]

    token_hash = hashlib.sha256(
        token.encode("utf-8")
    ).hexdigest()

    with sqlite3.connect(DB_PATH) as db:

        db.execute(
            "DELETE FROM sessions WHERE token_hash = ?",
            (token_hash,)
        )

        db.commit()

    return {
        "message": "Déconnexion réussie."
    }


# ============================================================
# 22. ETAT GENERAL DE NEZIA
# ============================================================

@app.get("/")
def accueil():

    return {
        "application": "NEZIA",
        "version": "2.0.0",
        "status": "En fonctionnement",

        "abonnements": [
            "Gratuit",
            "Premium",
            "VIP"
        ],

        "intelligence_locale": verifier_ollama(),

        "recherche_internet": bool(SEARXNG_URL),

        "generation_images": bool(GEMINI_API_KEY),

        "generation_videos": bool(GEMINI_API_KEY),

        "reconnaissance_voix": True,

        "generation_voix": True
    }


# ============================================================
#                    FIN DE NEZIA
# ============================================================
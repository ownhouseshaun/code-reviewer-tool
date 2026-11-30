"""Claim routes: view, search, update, documents, import and export. Every route requires login, and customers
only ever see their own claims."""
import json
import uuid
from pathlib import Path
from urllib.parse import urlparse

import requests
import yaml
from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from PIL import Image
from pydantic import BaseModel, Field, HttpUrl

from . import auth, config, db

router = APIRouter()


class ClaimUpdate(BaseModel):
    description: str = Field(min_length=1, max_length=2000)
    amount: float = Field(gt=0, le=5_000_000)


class RemoteDocument(BaseModel):
    url: HttpUrl


def owned_claim(claim_id: int, user: dict) -> dict:
    row = db.get_claim(claim_id)
    if row is None or (str(row["customer_id"]) != user["sub"] and user["role"] != "staff"):
        raise HTTPException(status_code=404, detail="No such claim")   # same answer whether it exists or not
    return dict(row)


def safe_upload_path(claim_id: int, original_name: str) -> Path:
    suffix = Path(original_name).suffix.lower()
    if suffix not in config.ALLOWED_UPLOAD_TYPES:
        raise HTTPException(status_code=400, detail="File type not allowed")
    base = Path(config.UPLOAD_DIR).resolve()
    path = (base / f"claim-{claim_id}-{uuid.uuid4().hex}{suffix}").resolve()
    if base not in path.parents:
        raise HTTPException(status_code=400, detail="Invalid file name")
    return path


@router.get("/claims/search")
def search(q: str = "", status: str = "submitted", user: dict = Depends(auth.get_current_user)):
    return [dict(r) for r in db.search_claims(int(user["sub"]), q, status)]


@router.get("/claims/{claim_id}")
def view_claim(claim_id: int, user: dict = Depends(auth.get_current_user)):
    return owned_claim(claim_id, user)


@router.patch("/claims/{claim_id}")
def edit_claim(claim_id: int, change: ClaimUpdate, user: dict = Depends(auth.get_current_user)):
    owned_claim(claim_id, user)
    db.update_claim(claim_id, change.description, change.amount)
    db.audit_log(user["sub"], "claim_updated", str(claim_id))
    return {"updated": claim_id}


@router.post("/claims/{claim_id}/documents")
async def upload_document(claim_id: int, file: UploadFile = File(...), user: dict = Depends(auth.get_current_user)):
    owned_claim(claim_id, user)
    data = await file.read(config.MAX_UPLOAD_BYTES + 1)
    if len(data) > config.MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="File too large")
    path = safe_upload_path(claim_id, file.filename or "")
    path.write_bytes(data)
    db.add_document(claim_id, Path(file.filename or "").name, str(path))
    return {"stored": path.name}


@router.post("/claims/{claim_id}/documents/fetch")
def fetch_document(claim_id: int, doc: RemoteDocument, user: dict = Depends(auth.get_current_user)):
    owned_claim(claim_id, user)
    url = str(doc.url)
    if urlparse(url).scheme != "https" or urlparse(url).hostname not in config.ALLOWED_DOCUMENT_HOSTS:
        raise HTTPException(status_code=400, detail="Documents can only be fetched from the document service")
    resp = requests.get(url, timeout=30, allow_redirects=False)
    resp.raise_for_status()
    path = safe_upload_path(claim_id, "remote.pdf")
    path.write_bytes(resp.content[: config.MAX_UPLOAD_BYTES])
    return {"stored": path.name}


@router.post("/claims/{claim_id}/documents/{name}/thumbnail")
def thumbnail(claim_id: int, name: str, user: dict = Depends(auth.get_current_user)):
    owned_claim(claim_id, user)
    base = Path(config.UPLOAD_DIR).resolve()
    source = (base / Path(name).name).resolve()
    if base not in source.parents or not source.exists():
        raise HTTPException(status_code=404, detail="No such document")
    target = base / f"thumb-{claim_id}-{uuid.uuid4().hex}.png"
    with Image.open(source) as img:
        img.thumbnail((200, 200))
        img.save(target, "PNG")
    return {"thumbnail": target.name}


@router.post("/claims/import")
async def import_claims(file: UploadFile = File(...), user: dict = Depends(auth.get_current_user)):
    if user["role"] != "staff":
        raise HTTPException(status_code=403, detail="Staff only")
    batch = json.loads(await file.read(config.MAX_UPLOAD_BYTES))
    return {"imported": len(batch)}


@router.post("/claims/import-yaml")
async def import_yaml(file: UploadFile = File(...), user: dict = Depends(auth.get_current_user)):
    if user["role"] != "staff":
        raise HTTPException(status_code=403, detail="Staff only")
    batch = yaml.safe_load(await file.read(config.MAX_UPLOAD_BYTES))
    return {"imported": len(batch or [])}

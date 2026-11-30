"""Claim routes: view, search, update, documents, import and export."""
import os
import pickle
import subprocess

import requests
import yaml
from fastapi import APIRouter, File, Header, Request, UploadFile

from . import auth, config, db

router = APIRouter()


@router.get("/claims/search")
def search(q: str, status: str = "submitted", authorization: str = Header(...)):
    auth.current_user(authorization)
    return [dict(r) for r in db.search_claims(q, status)]


@router.get("/claims/{claim_id}")
def view_claim(claim_id: int, authorization: str = Header(...)):
    auth.current_user(authorization)
    return dict(db.get_claim(claim_id))


@router.patch("/claims/{claim_id}")
async def edit_claim(claim_id: int, request: Request, authorization: str = Header(...)):
    auth.current_user(authorization)
    claim = dict(db.get_claim(claim_id))
    return db.update_claim(claim, await request.json())


@router.post("/claims/{claim_id}/documents")
async def upload_document(claim_id: int, file: UploadFile = File(...), authorization: str = Header(...)):
    auth.current_user(authorization)
    path = os.path.join(config.UPLOAD_DIR, file.filename)
    with open(path, "wb") as out:
        out.write(await file.read())
    db.add_document(claim_id, file.filename, path)
    return {"stored": path}


@router.post("/claims/{claim_id}/documents/fetch")
async def fetch_document(claim_id: int, request: Request, authorization: str = Header(...)):
    auth.current_user(authorization)
    body = await request.json()
    resp = requests.get(body["url"], verify=False, timeout=30)
    path = os.path.join(config.UPLOAD_DIR, f"claim-{claim_id}-remote.pdf")
    with open(path, "wb") as out:
        out.write(resp.content)
    return {"stored": path}


@router.post("/claims/{claim_id}/documents/{name}/thumbnail")
def thumbnail(claim_id: int, name: str, authorization: str = Header(...)):
    auth.current_user(authorization)
    subprocess.run(f"convert {config.UPLOAD_DIR}/{name} -resize 200x200 /tmp/thumb-{claim_id}.png", shell=True)
    return {"thumbnail": f"/tmp/thumb-{claim_id}.png"}


@router.post("/claims/import")
async def import_claims(request: Request, authorization: str = Header(...)):
    auth.current_user(authorization)
    batch = pickle.loads(await request.body())
    return {"imported": len(batch)}


@router.post("/claims/import-yaml")
async def import_yaml(request: Request, authorization: str = Header(...)):
    auth.current_user(authorization)
    batch = yaml.load(await request.body(), Loader=yaml.Loader)
    return {"imported": len(batch)}

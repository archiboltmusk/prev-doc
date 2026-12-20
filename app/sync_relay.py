"""Hardened zero-PHI E2EE sync relay router (SQLite + Postgres ready)."""
import hashlib
import hmac
import os
import re
import time
from collections import defaultdict, deque
from typing import Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import BigInteger, Column, Integer, String, Text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .database import Base, SessionLocal, engine

ROOM_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{8,128}$")
MAX_CIPHERTEXT_BYTES = int(os.getenv("SYNC_MAX_BYTES", str(5 * 1024 * 1024)))
RATE_LIMIT_PER_MIN = int(os.getenv("SYNC_RATE_LIMIT_PER_MIN", "60"))
MAX_REVISIONS_KEPT = int(os.getenv("SYNC_MAX_REVISIONS", "5"))

_hits: dict[str, deque[float]] = defaultdict(deque)


class SyncRoom(Base):
    __tablename__ = "sync_rooms"

    room_id = Column(String(128), primary_key=True, index=True)
    auth_hash = Column(String(64), nullable=False)
    revision = Column(BigInteger, nullable=False, default=1)
    version = Column(Integer, nullable=False, default=1)
    sender_device_id = Column(String(128), nullable=False)
    nonce_b64 = Column(String(64), nullable=False)
    ciphertext_b64 = Column(Text, nullable=False)
    byte_size = Column(Integer, nullable=False, default=0)
    updated_at_ms = Column(BigInteger, nullable=False)


class SyncRevision(Base):
    __tablename__ = "sync_revisions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    room_id = Column(String(128), index=True, nullable=False)
    revision = Column(BigInteger, nullable=False)
    version = Column(Integer, nullable=False, default=1)
    sender_device_id = Column(String(128), nullable=False)
    nonce_b64 = Column(String(64), nullable=False)
    ciphertext_b64 = Column(Text, nullable=False)
    byte_size = Column(Integer, nullable=False, default=0)
    updated_at_ms = Column(BigInteger, nullable=False)


Base.metadata.create_all(bind=engine)

router = APIRouter(prefix="/api/sync", tags=["sync-relay"])


def get_sync_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _check_rate_limit(bucket: str) -> None:
    if RATE_LIMIT_PER_MIN <= 0:
        return
    now = time.monotonic()
    q = _hits[bucket]
    while q and now - q[0] > 60.0:
        q.popleft()
    if len(q) >= RATE_LIMIT_PER_MIN:
        raise HTTPException(status_code=429, detail="rate_limited")
    q.append(now)


def _extract_bearer(authorization: Optional[str]) -> str:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="missing_bearer_token")
    token = authorization[7:].strip()
    if len(token) < 16:
        raise HTTPException(status_code=401, detail="weak_bearer_token")
    return token


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _validate_room_id(room_id: str) -> None:
    if not ROOM_ID_RE.match(room_id):
        raise HTTPException(status_code=400, detail="invalid_room_id")


def _etag(room: SyncRoom) -> str:
    return f'"r{room.revision}-{room.updated_at_ms}"'


def _envelope_dict(room: SyncRoom) -> dict:
    return {
        "version": room.version,
        "roomId": room.room_id,
        "revision": int(room.revision),
        "senderDeviceId": room.sender_device_id,
        "nonceB64": room.nonce_b64,
        "ciphertextB64": room.ciphertext_b64,
        "updatedAtMs": int(room.updated_at_ms),
    }


def _record_revision(db: Session, room: SyncRoom) -> None:
    db.add(SyncRevision(
        room_id=room.room_id,
        revision=int(room.revision),
        version=room.version,
        sender_device_id=room.sender_device_id,
        nonce_b64=room.nonce_b64,
        ciphertext_b64=room.ciphertext_b64,
        byte_size=room.byte_size,
        updated_at_ms=int(room.updated_at_ms),
    ))
    db.flush()
    rows = (
        db.query(SyncRevision)
        .filter(SyncRevision.room_id == room.room_id)
        .order_by(SyncRevision.revision.desc())
        .all()
    )
    for old in rows[MAX_REVISIONS_KEPT:]:
        db.delete(old)


class SyncPutPayload(BaseModel):
    version: int = Field(default=1, ge=1, le=10)
    expectedRevision: int = Field(default=0, ge=0)
    senderDeviceId: str = Field(min_length=1, max_length=128)
    nonceB64: str = Field(min_length=12, max_length=64)
    ciphertextB64: str = Field(min_length=1)
    updatedAtMs: Optional[int] = None


@router.put("/{room_id}")
def put_sync_envelope(
    room_id: str,
    payload: SyncPutPayload,
    response: Response,
    request: Request = None,
    authorization: Optional[str] = Header(default=None),
    db: Session = Depends(get_sync_db),
):
    _validate_room_id(room_id)
    _check_rate_limit(f"room:{room_id}")
    if request is not None and request.client:
        _check_rate_limit(f"ip:{request.client.host}")

    token_hash = _hash_token(_extract_bearer(authorization))
    byte_size = len(payload.ciphertextB64.encode("utf-8"))
    if byte_size > MAX_CIPHERTEXT_BYTES:
        raise HTTPException(status_code=413, detail="payload_too_large")

    now_ms = payload.updatedAtMs if payload.updatedAtMs is not None else int(time.time() * 1000)
    room = db.query(SyncRoom).filter(SyncRoom.room_id == room_id).first()

    if room is None:
        if payload.expectedRevision != 0:
            raise HTTPException(status_code=404, detail="room_not_found")
        room = SyncRoom(
            room_id=room_id,
            auth_hash=token_hash,
            revision=1,
            version=payload.version,
            sender_device_id=payload.senderDeviceId,
            nonce_b64=payload.nonceB64,
            ciphertext_b64=payload.ciphertextB64,
            byte_size=byte_size,
            updated_at_ms=now_ms,
        )
        db.add(room)
        try:
            db.flush()
            _record_revision(db, room)
            db.commit()
            db.refresh(room)
        except IntegrityError:
            db.rollback()
            existing = db.query(SyncRoom).filter(SyncRoom.room_id == room_id).first()
            if existing and not hmac.compare_digest(existing.auth_hash, token_hash):
                raise HTTPException(status_code=403, detail="auth_mismatch")
            raise HTTPException(
                status_code=409,
                detail={"error": "revision_conflict", "current": _envelope_dict(existing) if existing else None},
            )
    else:
        if not hmac.compare_digest(room.auth_hash, token_hash):
            raise HTTPException(status_code=403, detail="auth_mismatch")
        if payload.expectedRevision != int(room.revision):
            raise HTTPException(
                status_code=409,
                detail={"error": "revision_conflict", "current": _envelope_dict(room)},
            )
        room.revision = int(room.revision) + 1
        room.version = payload.version
        room.sender_device_id = payload.senderDeviceId
        room.nonce_b64 = payload.nonceB64
        room.ciphertext_b64 = payload.ciphertextB64
        room.byte_size = byte_size
        room.updated_at_ms = now_ms
        _record_revision(db, room)
        db.commit()
        db.refresh(room)

    response.headers["ETag"] = _etag(room)
    return _envelope_dict(room)


@router.get("/{room_id}")
def get_sync_envelope(
    room_id: str,
    response: Response,
    sinceRev: Optional[int] = Query(default=None, ge=0),
    if_none_match: Optional[str] = Header(default=None),
    authorization: Optional[str] = Header(default=None),
    db: Session = Depends(get_sync_db),
):
    _validate_room_id(room_id)
    _check_rate_limit(f"room:{room_id}")
    token_hash = _hash_token(_extract_bearer(authorization))
    room = db.query(SyncRoom).filter(SyncRoom.room_id == room_id).first()
    if room is None:
        raise HTTPException(status_code=404, detail="room_not_found")
    if not hmac.compare_digest(room.auth_hash, token_hash):
        raise HTTPException(status_code=403, detail="auth_mismatch")

    tag = _etag(room)
    if (sinceRev is not None and int(room.revision) <= sinceRev) or (if_none_match and if_none_match.strip() == tag):
        return Response(status_code=304, headers={"ETag": tag})

    response.headers["ETag"] = tag
    return _envelope_dict(room)


@router.get("/{room_id}/revisions")
def list_sync_revisions(
    room_id: str,
    authorization: Optional[str] = Header(default=None),
    db: Session = Depends(get_sync_db),
):
    _validate_room_id(room_id)
    token_hash = _hash_token(_extract_bearer(authorization))
    room = db.query(SyncRoom).filter(SyncRoom.room_id == room_id).first()
    if room is None:
        raise HTTPException(status_code=404, detail="room_not_found")
    if not hmac.compare_digest(room.auth_hash, token_hash):
        raise HTTPException(status_code=403, detail="auth_mismatch")

    rows = (
        db.query(SyncRevision)
        .filter(SyncRevision.room_id == room_id)
        .order_by(SyncRevision.revision.desc())
        .all()
    )
    return {
        "roomId": room_id,
        "revisions": [
            {
                "revision": int(r.revision),
                "senderDeviceId": r.sender_device_id,
                "byteSize": int(r.byte_size),
                "updatedAtMs": int(r.updated_at_ms),
            }
            for r in rows
        ],
    }


@router.post("/{room_id}/rollback/{target_rev}")
def rollback_sync_revision(
    room_id: str,
    target_rev: int,
    response: Response,
    authorization: Optional[str] = Header(default=None),
    db: Session = Depends(get_sync_db),
):
    _validate_room_id(room_id)
    token_hash = _hash_token(_extract_bearer(authorization))
    room = db.query(SyncRoom).filter(SyncRoom.room_id == room_id).first()
    if room is None:
        raise HTTPException(status_code=404, detail="room_not_found")
    if not hmac.compare_digest(room.auth_hash, token_hash):
        raise HTTPException(status_code=403, detail="auth_mismatch")

    snap = (
        db.query(SyncRevision)
        .filter(SyncRevision.room_id == room_id, SyncRevision.revision == target_rev)
        .first()
    )
    if snap is None:
        raise HTTPException(status_code=404, detail="revision_not_found")

    room.revision = int(room.revision) + 1
    room.version = snap.version
    room.sender_device_id = f"rollback-{snap.revision}"
    room.nonce_b64 = snap.nonce_b64
    room.ciphertext_b64 = snap.ciphertext_b64
    room.byte_size = snap.byte_size
    room.updated_at_ms = int(time.time() * 1000)
    _record_revision(db, room)
    db.commit()
    db.refresh(room)
    response.headers["ETag"] = _etag(room)
    return _envelope_dict(room)


@router.delete("/{room_id}")
def delete_sync_room(
    room_id: str,
    authorization: Optional[str] = Header(default=None),
    db: Session = Depends(get_sync_db),
):
    _validate_room_id(room_id)
    token_hash = _hash_token(_extract_bearer(authorization))
    room = db.query(SyncRoom).filter(SyncRoom.room_id == room_id).first()
    if room is None:
        raise HTTPException(status_code=404, detail="room_not_found")
    if not hmac.compare_digest(room.auth_hash, token_hash):
        raise HTTPException(status_code=403, detail="auth_mismatch")
    db.query(SyncRevision).filter(SyncRevision.room_id == room_id).delete()
    db.delete(room)
    db.commit()
    return {"status": "deleted", "roomId": room_id}

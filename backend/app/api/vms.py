import re
import uuid
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy.orm import Session

from app.api.deps import current_user, get_db
from app.core.clientip import client_ip
from app.audit.service import AuditError, record_event
from app.core.logging import redact
from app.db.models import AppUser, Vm
from app.vms import service

router = APIRouter(prefix="/vms", tags=["vms"])

Env = Literal["development", "test", "staging", "production"]
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.\-]{0,99}$")
_HOST = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                   r"(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
_PLAIN = re.compile(r"^[^\x00-\x1f\x7f]*$")


class _Fields(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    @field_validator("name", check_fields=False)
    @classmethod
    def _name(cls, v):
        if v is not None and not _NAME.match(v):
            raise ValueError("invalid name")
        return v

    @field_validator("hostname", check_fields=False)
    @classmethod
    def _host(cls, v):
        if v is not None and not _HOST.match(v):
            raise ValueError("invalid hostname")
        return v

    @field_validator("ip_address", check_fields=False)
    @classmethod
    def _ip(cls, v):
        if v is None:
            return v
        try:
            return service.normalize_ip(v)
        except ValueError:
            raise ValueError("invalid IP address")

    @field_validator("os", "application", "owner_team", check_fields=False)
    @classmethod
    def _plain(cls, v):
        if v is not None and not _PLAIN.match(v):
            raise ValueError("invalid characters")
        return v

    @field_validator("notes", check_fields=False)
    @classmethod
    def _notes(cls, v):
        if v is not None and redact(v) != v:
            raise ValueError("notes must not contain credentials; store them as secrets")
        return v


class VmCreate(_Fields):
    name: str = Field(min_length=1, max_length=100)
    hostname: str = Field(min_length=1, max_length=253)
    ip_address: str = Field(min_length=2, max_length=45)
    environment: Env
    os: str | None = Field(default=None, max_length=100)
    application: str | None = Field(default=None, max_length=100)
    owner_team: str | None = Field(default=None, max_length=100)
    notes: str | None = Field(default=None, max_length=2000)


class VmUpdate(_Fields):
    name: str | None = Field(default=None, min_length=1, max_length=100)
    hostname: str | None = Field(default=None, min_length=1, max_length=253)
    ip_address: str | None = Field(default=None, min_length=2, max_length=45)
    environment: Env | None = None
    os: str | None = Field(default=None, max_length=100)
    application: str | None = Field(default=None, max_length=100)
    owner_team: str | None = Field(default=None, max_length=100)
    notes: str | None = Field(default=None, max_length=2000)
    ip_change_reason: str | None = Field(default=None, max_length=200)

    @field_validator("ip_change_reason")
    @classmethod
    def _reason(cls, v):
        if v is not None and (not _PLAIN.match(v) or redact(v) != v):
            raise ValueError("invalid reason")
        return v


def _out(vm: Vm) -> dict:
    return {"id": str(vm.id), "name": vm.name, "hostname": vm.hostname,
            "ip_address": vm.ip_address, "environment": vm.environment, "os": vm.os,
            "application": vm.application, "owner_team": vm.owner_team, "status": vm.status,
            "notes": vm.notes, "created_at": vm.created_at, "updated_at": vm.updated_at}


def _audit(db, request, user, action, vm_id) -> None:
    record_event(db, action=action, result="success", user_id=user.id,
                 device_id=request.state.device_id, resource_type="vm", resource_id=str(vm_id),
                 source_ip=client_ip(request))


def _commit_or_fail(db: Session) -> None:
    try:
        db.commit()
    except Exception:
        db.rollback()
        raise HTTPException(409, "Conflict")  # e.g. duplicate name


def _run(db: Session, fn):
    """Run fn; any audit failure aborts the whole change (fail closed)."""
    try:
        return fn()
    except AuditError:
        db.rollback()
        raise HTTPException(500, "Internal error")


@router.post("", status_code=201)
def create(body: VmCreate, request: Request, user: AppUser = Depends(current_user),
           db: Session = Depends(get_db)):
    def go():
        vm, warnings = service.create_vm(db, user.id, body.model_dump())
        _audit(db, request, user, "vm_create", vm.id)
        return vm, warnings
    try:
        vm, warnings = _run(db, go)
    except HTTPException:
        raise
    except Exception:
        db.rollback()
        raise HTTPException(409, "Conflict")
    _commit_or_fail(db)
    return {**_out(vm), "warnings": warnings}


@router.get("")
def list_(environment: Env | None = None, status: Literal["active", "disabled"] | None = None,
          limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0, le=100000),
          user: AppUser = Depends(current_user), db: Session = Depends(get_db)):
    return [_out(v) for v in service.list_vms(db, user.id, environment, status, limit, offset)]


def _found(vm):
    if vm is None:
        raise HTTPException(404, "Not found")  # same answer for missing and foreign IDs
    return vm


@router.get("/{vm_id}")
def read(vm_id: uuid.UUID, user: AppUser = Depends(current_user), db: Session = Depends(get_db)):
    return _out(_found(service.get_vm(db, user.id, vm_id)))


@router.patch("/{vm_id}")
def update(vm_id: uuid.UUID, body: VmUpdate, request: Request,
           user: AppUser = Depends(current_user), db: Session = Depends(get_db)):
    changes = body.model_dump(exclude_unset=True, exclude={"ip_change_reason"})
    changes = {k: v for k, v in changes.items() if v is not None}

    def go():
        res = _found(service.update_vm(db, user.id, vm_id, changes, body.ip_change_reason))
        vm, ip_changed, warnings = res
        _audit(db, request, user, "vm_update", vm.id)
        if ip_changed:
            _audit(db, request, user, "ip_change", vm.id)
        return vm, warnings
    try:
        vm, warnings = _run(db, go)
    except HTTPException:
        db.rollback()
        raise
    except Exception:
        db.rollback()
        raise HTTPException(409, "Conflict")
    _commit_or_fail(db)
    return {**_out(vm), "warnings": warnings}


def _status_change(vm_id, request, user, db, status, action):
    def go():
        vm = _found(service.set_status(db, user.id, vm_id, status))
        _audit(db, request, user, action, vm.id)
        return vm
    try:
        vm = _run(db, go)
    except HTTPException:
        db.rollback()
        raise
    _commit_or_fail(db)
    return _out(vm)


@router.post("/{vm_id}/disable")
def disable(vm_id: uuid.UUID, request: Request, user: AppUser = Depends(current_user),
            db: Session = Depends(get_db)):
    return _status_change(vm_id, request, user, db, "disabled", "vm_disable")


@router.post("/{vm_id}/enable")
def enable(vm_id: uuid.UUID, request: Request, user: AppUser = Depends(current_user),
           db: Session = Depends(get_db)):
    return _status_change(vm_id, request, user, db, "active", "vm_enable")


@router.delete("/{vm_id}")
def delete(vm_id: uuid.UUID, request: Request, user: AppUser = Depends(current_user),
           db: Session = Depends(get_db)):
    from app.vault.service import has_live_secrets
    if service.get_vm(db, user.id, vm_id) is not None and has_live_secrets(db, user.id, vm_id):
        raise HTTPException(409, "VM still has secrets attached")

    def go():
        vm = _found(service.soft_delete(db, user.id, vm_id))
        _audit(db, request, user, "vm_delete", vm.id)
    try:
        _run(db, go)
    except HTTPException:
        db.rollback()
        raise
    _commit_or_fail(db)
    return {"status": "deleted"}


@router.get("/{vm_id}/ip-history")
def history(vm_id: uuid.UUID, user: AppUser = Depends(current_user),
            db: Session = Depends(get_db)):
    rows = _found(service.ip_history(db, user.id, vm_id))
    return [{"previous_ip": r.previous_ip, "new_ip": r.new_ip, "changed_by": str(r.changed_by),
             "changed_at": r.changed_at, "context": r.context} for r in rows]

"""VM inventory logic. All access is owner-scoped; deletion is a soft delete."""
import ipaddress
import uuid
from datetime import datetime, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models import Vm, VmIpHistory

EDITABLE = ("name", "hostname", "ip_address", "environment", "os", "application",
            "owner_team", "notes")


def normalize_ip(value: str) -> str:
    ip = ipaddress.ip_address(value.strip())
    if ip.is_unspecified or ip.is_multicast:
        raise ValueError("not a usable host address")
    return str(ip)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _live(owner_id: uuid.UUID):
    return (Vm.owner_user_id == owner_id, Vm.deleted_at.is_(None))


def get_vm(db: Session, owner_id: uuid.UUID, vm_id: uuid.UUID, lock: bool = False) -> Vm | None:
    q = select(Vm).where(Vm.id == vm_id, *_live(owner_id))
    return db.execute(q.with_for_update() if lock else q).scalar_one_or_none()


def list_vms(db: Session, owner_id: uuid.UUID, environment: str | None, status: str | None,
             limit: int, offset: int) -> list[Vm]:
    q = select(Vm).where(*_live(owner_id)).order_by(Vm.name).limit(limit).offset(offset)
    if environment:
        q = q.where(Vm.environment == environment)
    if status:
        q = q.where(Vm.status == status)
    return list(db.execute(q).scalars())


def _ip_shared(db: Session, owner_id: uuid.UUID, ip: str, exclude: uuid.UUID | None) -> bool:
    q = select(func.count()).select_from(Vm).where(*_live(owner_id), Vm.ip_address == ip)
    if exclude:
        q = q.where(Vm.id != exclude)
    return db.execute(q).scalar_one() > 0


def create_vm(db: Session, owner_id: uuid.UUID, data: dict, now: datetime | None = None
              ) -> tuple[Vm, list[str]]:
    now = now or _now()
    vm = Vm(owner_user_id=owner_id, created_at=now, updated_at=now, status="active", **data)
    db.add(vm)
    db.flush()
    db.add(VmIpHistory(vm_id=vm.id, previous_ip=None, new_ip=vm.ip_address, changed_by=owner_id,
                       changed_at=now, context="initial assignment"))
    db.flush()
    warnings = ["ip_in_use_by_other_vm"] if _ip_shared(db, owner_id, vm.ip_address, vm.id) else []
    return vm, warnings


def update_vm(db: Session, owner_id: uuid.UUID, vm_id: uuid.UUID, changes: dict,
              ip_change_reason: str | None, now: datetime | None = None
              ) -> tuple[Vm, bool, list[str]] | None:
    """Returns (vm, ip_changed, warnings) or None when the VM is not visible to the owner."""
    now = now or _now()
    vm = get_vm(db, owner_id, vm_id, lock=True)
    if vm is None:
        return None
    previous_ip, ip_changed = vm.ip_address, False
    for key, value in changes.items():
        if key in EDITABLE:  # mass-assignment guard: only whitelisted fields
            setattr(vm, key, value)
    if vm.ip_address != previous_ip:
        ip_changed = True
        db.add(VmIpHistory(vm_id=vm.id, previous_ip=previous_ip, new_ip=vm.ip_address,
                           changed_by=owner_id, changed_at=now,
                           context=(ip_change_reason or "updated")[:200]))
    vm.updated_at = now
    db.flush()
    warnings = ["ip_in_use_by_other_vm"] if ip_changed and _ip_shared(
        db, owner_id, vm.ip_address, vm.id) else []
    return vm, ip_changed, warnings


def set_status(db: Session, owner_id: uuid.UUID, vm_id: uuid.UUID, status: str,
               now: datetime | None = None) -> Vm | None:
    vm = get_vm(db, owner_id, vm_id, lock=True)
    if vm is None:
        return None
    vm.status = status
    vm.updated_at = now or _now()
    db.flush()
    return vm


def soft_delete(db: Session, owner_id: uuid.UUID, vm_id: uuid.UUID,
                now: datetime | None = None) -> Vm | None:
    vm = get_vm(db, owner_id, vm_id, lock=True)
    if vm is None:
        return None
    vm.deleted_at = now or _now()
    vm.status = "disabled"
    vm.updated_at = vm.deleted_at
    db.flush()
    return vm


def ip_history(db: Session, owner_id: uuid.UUID, vm_id: uuid.UUID) -> list[VmIpHistory] | None:
    if get_vm(db, owner_id, vm_id) is None:
        return None
    return list(db.execute(select(VmIpHistory).where(VmIpHistory.vm_id == vm_id)
                           .order_by(VmIpHistory.id)).scalars())

"""Typed State Channels, DeltaChannel (O(N) checkpoints), and oversized payload offloading."""

from __future__ import annotations

import copy
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

from meowflow.domain.ports import sha256_hex


@dataclass(frozen=True, slots=True)
class Overwrite:
    """Explicit escape hatch replacing an aggregate channel value instead of reducing."""

    value: Any


@dataclass(frozen=True, slots=True)
class RemoveItem:
    """Delete-by-id sentinel for id-keyed append/message channels."""

    item_id: str


@dataclass(frozen=True, slots=True)
class DeltaSnapshot:
    """Periodic base snapshot for DeltaChannel reducing O(N^2) checkpoint growth to O(N)."""

    step: int
    items: tuple[Any, ...]


class ChannelConflictError(ValueError):
    """Raised when multiple parallel writes collide on a single-writer LastValue channel."""


@runtime_checkable
class BaseChannel(Protocol):
    """Typed channel reducer interface compiled into the Pregel superstep graph."""

    @property
    def name(self) -> str: ...

    @property
    def tracked(self) -> bool: ...

    def default(self) -> Any: ...

    def update(self, current: Any, values: Sequence[Any]) -> Any: ...

    def on_superstep_end(self, current: Any) -> Any: ...


class LastValue:
    """Stores the single update written in a superstep; rejects conflicting multi-writes."""

    def __init__(self, name: str, default_value: Any = None) -> None:
        self._name = name
        self._default = default_value

    @property
    def name(self) -> str:
        return self._name

    @property
    def tracked(self) -> bool:
        return True

    def default(self) -> Any:
        return copy.deepcopy(self._default)

    def update(self, current: Any, values: Sequence[Any]) -> Any:
        if not values:
            return current
        if len(values) > 1:
            raise ChannelConflictError(
                f"Channel '{self._name}' (LastValue) received {len(values)} writes in one superstep"
            )
        val = values[0]
        return val.value if isinstance(val, Overwrite) else copy.deepcopy(val)

    def on_superstep_end(self, current: Any) -> Any:
        return current


class AnyValue:
    """Accepts concurrent writes in a superstep and keeps the last deterministically ordered one."""

    def __init__(self, name: str, default_value: Any = None) -> None:
        self._name = name
        self._default = default_value

    @property
    def name(self) -> str:
        return self._name

    @property
    def tracked(self) -> bool:
        return True

    def default(self) -> Any:
        return copy.deepcopy(self._default)

    def update(self, current: Any, values: Sequence[Any]) -> Any:
        if not values:
            return current
        val = values[-1]
        return val.value if isinstance(val, Overwrite) else copy.deepcopy(val)

    def on_superstep_end(self, current: Any) -> Any:
        return current


class BinaryOperatorAggregate:
    """Associative binary reducer channel with Overwrite escape hatch."""

    def __init__(
        self,
        name: str,
        operator: Callable[[Any, Any], Any],
        default_factory: Callable[[], Any],
    ) -> None:
        self._name = name
        self._operator = operator
        self._default_factory = default_factory

    @property
    def name(self) -> str:
        return self._name

    @property
    def tracked(self) -> bool:
        return True

    def default(self) -> Any:
        return self._default_factory()

    def update(self, current: Any, values: Sequence[Any]) -> Any:
        acc = copy.deepcopy(current)
        for val in values:
            if isinstance(val, Overwrite):
                acc = copy.deepcopy(val.value)
            else:
                acc = self._operator(acc, copy.deepcopy(val))
        return acc

    def on_superstep_end(self, current: Any) -> Any:
        return current


class EphemeralValue:
    """Lives for exactly one superstep and automatically resets to default afterward."""

    def __init__(self, name: str, default_value: Any = None) -> None:
        self._name = name
        self._default = default_value

    @property
    def name(self) -> str:
        return self._name

    @property
    def tracked(self) -> bool:
        return True

    def default(self) -> Any:
        return copy.deepcopy(self._default)

    def update(self, current: Any, values: Sequence[Any]) -> Any:
        if not values:
            return current
        val = values[-1]
        return val.value if isinstance(val, Overwrite) else copy.deepcopy(val)

    def on_superstep_end(self, current: Any) -> Any:
        del current
        return self.default()


class UntrackedValue:
    """Transient runtime channel intentionally excluded from durable checkpoints."""

    def __init__(self, name: str, default_value: Any = None) -> None:
        self._name = name
        self._default = default_value

    @property
    def name(self) -> str:
        return self._name

    @property
    def tracked(self) -> bool:
        return False

    def default(self) -> Any:
        return copy.deepcopy(self._default)

    def update(self, current: Any, values: Sequence[Any]) -> Any:
        if not values:
            return current
        val = values[-1]
        return val.value if isinstance(val, Overwrite) else copy.deepcopy(val)

    def on_superstep_end(self, current: Any) -> Any:
        return current


class Topic:
    """Pub-sub list channel accumulating outputs per step or across steps."""

    def __init__(self, name: str, *, accumulate: bool = False) -> None:
        self._name = name
        self._accumulate = accumulate

    @property
    def name(self) -> str:
        return self._name

    @property
    def tracked(self) -> bool:
        return True

    def default(self) -> list[Any]:
        return []

    def update(self, current: Any, values: Sequence[Any]) -> list[Any]:
        base = list(current) if self._accumulate else []
        for val in values:
            if isinstance(val, Overwrite):
                base = list(val.value)
            elif isinstance(val, list):
                base.extend(copy.deepcopy(val))
            else:
                base.append(copy.deepcopy(val))
        return base

    def on_superstep_end(self, current: Any) -> Any:
        return current if self._accumulate else []


class NamedBarrierValue:
    """Explicit Fan-In barrier that opens only once all required producer names arrive."""

    def __init__(self, name: str, required_names: set[str]) -> None:
        if not required_names:
            raise ValueError("NamedBarrierValue requires at least one producer name")
        self._name = name
        self._required = frozenset(required_names)

    @property
    def name(self) -> str:
        return self._name

    @property
    def tracked(self) -> bool:
        return True

    @property
    def required_names(self) -> frozenset[str]:
        return self._required

    def default(self) -> dict[str, Any]:
        return {"seen": [], "ready": False}

    def update(self, current: Any, values: Sequence[Any]) -> dict[str, Any]:
        seen = set(current.get("seen", [])) if isinstance(current, dict) else set()
        for val in values:
            if isinstance(val, Overwrite):
                seen = set(val.value)
            elif isinstance(val, str):
                seen.add(val)
            elif isinstance(val, (list, set, tuple)):
                seen.update(str(v) for v in val)
        ready = self._required.issubset(seen)
        return {"seen": sorted(seen), "ready": ready}

    def on_superstep_end(self, current: Any) -> dict[str, Any]:
        if isinstance(current, dict) and current.get("ready"):
            return self.default()
        return current if isinstance(current, dict) else self.default()


class MessageLogChannel:
    """ID-keyed message/item log channel supporting upsert and RemoveItem deletion."""

    def __init__(self, name: str, *, id_key: str = "id") -> None:
        self._name = name
        self._id_key = id_key

    @property
    def name(self) -> str:
        return self._name

    @property
    def tracked(self) -> bool:
        return True

    def default(self) -> list[dict[str, Any]]:
        return []

    def update(self, current: Any, values: Sequence[Any]) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = [copy.deepcopy(x) for x in (current or [])]
        for raw in values:
            if isinstance(raw, Overwrite):
                items = [copy.deepcopy(x) for x in raw.value]
                continue
            batch = raw if isinstance(raw, list) else [raw]
            for entry in batch:
                if isinstance(entry, RemoveItem):
                    items = [x for x in items if x.get(self._id_key) != entry.item_id]
                elif isinstance(entry, dict):
                    entry_id = entry.get(self._id_key)
                    if entry_id is not None:
                        replaced = False
                        for idx, existing in enumerate(items):
                            if existing.get(self._id_key) == entry_id:
                                items[idx] = copy.deepcopy(entry)
                                replaced = True
                                break
                        if not replaced:
                            items.append(copy.deepcopy(entry))
                    else:
                        items.append(copy.deepcopy(entry))
        return items

    def on_superstep_end(self, current: Any) -> Any:
        return current


class DeltaChannel:
    """Append-only delta channel emitting periodic snapshots to keep persistence O(N)."""

    def __init__(
        self,
        name: str,
        *,
        snapshot_frequency: int = 50,
    ) -> None:
        if snapshot_frequency < 1:
            raise ValueError("snapshot_frequency must be >= 1")
        self._name = name
        self._snapshot_frequency = snapshot_frequency

    @property
    def name(self) -> str:
        return self._name

    @property
    def tracked(self) -> bool:
        return True

    @property
    def snapshot_frequency(self) -> int:
        return self._snapshot_frequency

    def default(self) -> list[Any]:
        return []

    def update(self, current: Any, values: Sequence[Any]) -> list[Any]:
        items = list(copy.deepcopy(current or []))
        for val in values:
            if isinstance(val, Overwrite):
                items = list(copy.deepcopy(val.value))
            elif isinstance(val, list):
                items.extend(copy.deepcopy(val))
            else:
                items.append(copy.deepcopy(val))
        return items

    def on_superstep_end(self, current: Any) -> Any:
        return current

    @staticmethod
    def reconstruct_from_deltas(
        base_snapshot: DeltaSnapshot | None,
        deltas: Sequence[Sequence[Any]],
    ) -> list[Any]:
        """Two-phase reconstruction: load latest snapshot then apply subsequent deltas."""
        items: list[Any] = list(copy.deepcopy(base_snapshot.items)) if base_snapshot else []
        for delta in deltas:
            for entry in delta:
                if isinstance(entry, dict) and entry.get("__overwrite__") is True:
                    items = list(copy.deepcopy(entry["value"]))
                else:
                    items.append(copy.deepcopy(entry))
        return items


@dataclass(slots=True)
class BlobOffloadStore:
    """Content-addressed SHA-256 offload store preventing checkpoint payload bloat."""

    threshold_bytes: int = 16_384
    _blobs: dict[str, str] = field(default_factory=dict)

    def maybe_offload(self, value: Any) -> Any:
        if isinstance(value, str) and len(value.encode("utf-8")) > self.threshold_bytes:
            digest = sha256_hex(value)
            self._blobs[digest] = value
            return {
                "__meowflow_offload__": True,
                "sha256": digest,
                "preview": value[:256],
                "byte_length": len(value.encode("utf-8")),
            }
        return value

    def rehydrate(self, value: Any) -> Any:
        if isinstance(value, dict) and value.get("__meowflow_offload__") is True:
            digest = str(value["sha256"])
            blob = self._blobs.get(digest)
            if blob is None:
                raise KeyError(f"Offloaded blob '{digest}' not found")
            if sha256_hex(blob) != digest:
                raise ValueError(f"Offloaded blob integrity mismatch for '{digest}'")
            return blob
        return value


class StateSchema:
    """Compiled state schema binding channel specs and deterministic superstep updates."""

    def __init__(
        self,
        channels: Sequence[BaseChannel],
        *,
        offload_store: BlobOffloadStore | None = None,
    ) -> None:
        self._channels: dict[str, BaseChannel] = {}
        for ch in channels:
            if ch.name in self._channels:
                raise ValueError(f"Duplicate channel name '{ch.name}'")
            self._channels[ch.name] = ch
        self._offload_store = offload_store

    @property
    def channels(self) -> dict[str, BaseChannel]:
        return dict(self._channels)

    def initial_state(self, seed: dict[str, Any] | None = None) -> dict[str, Any]:
        state = {name: ch.default() for name, ch in self._channels.items()}
        if seed:
            for key, value in seed.items():
                if key in self._channels:
                    state[key] = self._channels[key].update(state[key], [value])
                else:
                    state[key] = copy.deepcopy(value)
        return state

    def apply_writes(
        self,
        state: dict[str, Any],
        writes_by_channel: dict[str, list[Any]],
    ) -> dict[str, Any]:
        next_state = copy.deepcopy(state)
        for key in sorted(writes_by_channel.keys()):
            values = writes_by_channel[key]
            if not values:
                continue
            if key in self._channels:
                next_state[key] = self._channels[key].update(
                    next_state.get(key, self._channels[key].default()),
                    values,
                )
            else:
                if len(values) > 1:
                    raise ChannelConflictError(
                        f"Implicit LastValue key '{key}' received {len(values)} writes in one superstep"
                    )
                val = values[0]
                next_state[key] = val.value if isinstance(val, Overwrite) else copy.deepcopy(val)
        return next_state

    def finalize_superstep(self, state: dict[str, Any]) -> dict[str, Any]:
        next_state = copy.deepcopy(state)
        for name, ch in self._channels.items():
            if name in next_state:
                next_state[name] = ch.on_superstep_end(next_state[name])
        return next_state

    def serialize_for_checkpoint(self, state: dict[str, Any]) -> dict[str, Any]:
        """Strip UntrackedValue channels and offload oversized payloads before checkpointing."""
        persisted: dict[str, Any] = {}
        for key, value in state.items():
            ch = self._channels.get(key)
            if ch is not None and not ch.tracked:
                continue
            persisted[key] = (
                self._offload_store.maybe_offload(value)
                if self._offload_store is not None
                else copy.deepcopy(value)
            )
        return persisted

    def restore_from_checkpoint(self, persisted: dict[str, Any]) -> dict[str, Any]:
        restored = self.initial_state()
        for key, value in persisted.items():
            restored[key] = (
                self._offload_store.rehydrate(value)
                if self._offload_store is not None
                else copy.deepcopy(value)
            )
        return restored

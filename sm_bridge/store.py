"""
NANDA Delta Store

Simple in-memory delta store for tracking agent changes.
Provides the foundation for registry-to-registry delta sync.

For production use, extend this class to persist deltas to a database.
"""

from __future__ import annotations

import threading
import warnings
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Protocol

from .models import SmAgentFacts, SmAgentFactsDelta


class DeltaStoreProtocol(Protocol):
    """Protocol for delta store implementations."""

    def add(self, action: str, agent: SmAgentFacts) -> SmAgentFactsDelta:
        """Record a new delta."""
        ...

    def since(self, seq: int) -> list[SmAgentFactsDelta]:
        """Get all deltas since a sequence number."""
        ...

    def snapshot(self) -> list[SmAgentFactsDelta]:
        """The most recent delta for each agent, in sequence order."""
        ...

    @property
    def next_seq(self) -> int:
        """Get the next sequence number."""
        ...


class DeltaStore:
    """In-memory delta store for NANDA agent changes.

    Thread-safe implementation suitable for development and testing.
    For production, subclass and override to persist to a database.

    Usage:
        store = DeltaStore()

        # Record a change
        delta = store.add("upsert", agent_facts)

        # Get changes since seq 0
        deltas = store.since(0)

        # Get next sequence number for polling
        next_seq = store.next_seq
    """

    def __init__(self, max_deltas: int | None = None):
        """Initialize the delta store.

        Args:
            max_deltas: Deprecated and ignored. The log is append-only.
        """
        if max_deltas is not None:
            warnings.warn(
                "max_deltas is ignored: the delta log is append-only. Pruning "
                "dropped the OLDEST deltas while the catalog was rebuilt by "
                "replaying from zero, so an agent whose only upsert had aged out "
                "vanished with no error. An agent's history is evidence, and a "
                "registry that silently forgets what it served cannot be audited "
                "for what it served.",
                DeprecationWarning,
                stacklevel=2,
            )
        self._lock = threading.Lock()
        self._seq = 0
        self._deltas: list[SmAgentFactsDelta] = []
        # The most recent delta per agent id, so rebuilding current state costs
        # one entry per agent rather than a replay of the whole log. A complete
        # log must not make the read path grow without bound.
        self._latest: dict[str, SmAgentFactsDelta] = {}
        # Agent id -> the federated peer that introduced it. An id with history and no
        # entry here is local. Held for a whole add, so a local add and a peer's add for
        # one id cannot interleave.
        self._origin_lock = threading.RLock()
        self._origins: dict[str, str] = {}

    def add(self, action: str, agent: SmAgentFacts) -> SmAgentFactsDelta:
        """Record a new local delta. The agent is this registry's own from here on.

        Args:
            action: Delta action type ("upsert", "delete", "revoke")
            agent: Agent facts to record

        Returns:
            The created delta with assigned sequence number
        """
        with self._origin_lock, self._lock:
            self._origins.pop(agent.id, None)
            self._seq += 1
            delta = SmAgentFactsDelta(
                seq=self._seq,
                action=action,
                recorded_at=datetime.now(timezone.utc),
                agent=agent,
                signature=None,
            )
            self._deltas.append(delta)
            self._latest[agent.id] = delta
            return delta

    def add_from(self, origin: str, action: str, agent: SmAgentFacts) -> SmAgentFactsDelta | None:
        """Record a delta received from the peer ``origin``, or refuse it with ``None``.

        A peer may introduce an agent id this store has never seen and may later change
        the ids it introduced. It may not touch an agent that is local or came from
        another peer, including one that was deleted or revoked.
        """
        with self._origin_lock:
            holder = self._origins.get(agent.id)
            if holder is None:
                if action != "upsert" or self._has_history(agent.id):
                    return None
            elif holder != origin:
                return None
            delta = self.add(action, agent)
            self._origins[agent.id] = origin
            return delta

    def _has_history(self, agent_id: str) -> bool:
        with self._lock:
            if agent_id in self._latest:
                return True
        # A subclass that loads history from elsewhere overrides `snapshot`.
        if type(self).snapshot is DeltaStore.snapshot:
            return False
        return any(d.agent.id == agent_id for d in self.snapshot())

    def origins(self) -> dict[str, str]:
        """Agent id -> the peer that introduced it. Local agents are not listed."""
        with self._origin_lock:
            return dict(self._origins)

    def restore_origins(self, origins: Mapping[str, str]) -> None:
        """Load origins saved from :meth:`origins`.

        A subclass that persists deltas MUST persist these too. Until they are restored,
        every loaded agent counts as local and its peer's updates are refused.
        """
        with self._origin_lock:
            self._origins.update(origins)

    def since(self, seq: int) -> list[SmAgentFactsDelta]:
        """Get all deltas since a sequence number.

        Args:
            seq: Sequence number to start from (exclusive)

        Returns:
            List of deltas with seq > the provided value
        """
        with self._lock:
            return [d for d in self._deltas if d.seq > seq]

    def snapshot(self) -> list[SmAgentFactsDelta]:
        """The most recent delta for each agent, in sequence order.

        A `delete` or `revoke` is kept: a removal is a fact about the agent, not
        the absence of one, and dropping it would resurrect the agent on the next
        rebuild.

        Equivalent to replaying `since(0)`, and `current_facts` is tested against
        that equivalence — this is an optimisation, not a different answer.

        A subclass that persists deltas MUST override this; the default reads the
        in-memory index and would be wrong for a store whose history lives
        elsewhere.
        """
        with self._lock:
            return sorted(self._latest.values(), key=lambda d: d.seq)

    def get(self, seq: int) -> SmAgentFactsDelta | None:
        """Get a specific delta by sequence number.

        Args:
            seq: Sequence number to retrieve

        Returns:
            The delta if found, None otherwise
        """
        with self._lock:
            for d in self._deltas:
                if d.seq == seq:
                    return d
            return None

    @property
    def next_seq(self) -> int:
        """Get the next sequence number that will be assigned."""
        with self._lock:
            return self._seq + 1

    @property
    def current_seq(self) -> int:
        """Get the current (most recent) sequence number."""
        with self._lock:
            return self._seq

    def clear(self) -> None:
        """Clear all deltas (useful for testing)."""
        with self._origin_lock, self._lock:
            self._seq = 0
            self._deltas = []
            self._latest = {}
            self._origins = {}

    def __len__(self) -> int:
        """Return the number of stored deltas."""
        with self._lock:
            return len(self._deltas)


class PersistentDeltaStore(DeltaStore):
    """Base class for persistent delta store implementations.

    Subclass this and implement the abstract methods to persist
    deltas to a database.

    Example PostgreSQL implementation:

        class PostgresDeltaStore(PersistentDeltaStore):
            def __init__(self, dsn: str):
                super().__init__()
                self._dsn = dsn
                self._init_schema()
                self._load_seq()

            def _persist(self, delta: SmAgentFactsDelta) -> None:
                # INSERT INTO nanda_deltas ...
                pass

            def _load_since(self, seq: int) -> list[SmAgentFactsDelta]:
                # SELECT * FROM nanda_deltas WHERE seq > ...
                pass
    """

    def add(self, action: str, agent: SmAgentFacts) -> SmAgentFactsDelta:
        """Record a delta and persist it."""
        delta = super().add(action, agent)
        self._persist(delta)
        return delta

    def since(self, seq: int) -> list[SmAgentFactsDelta]:
        """Load deltas from persistent storage."""
        # Try persistent storage first
        persisted = self._load_since(seq)
        if persisted:
            return persisted
        # Fall back to in-memory
        return super().since(seq)

    def _persist(self, delta: SmAgentFactsDelta) -> None:
        """Persist a delta to storage. Override in subclass."""
        pass

    def _load_since(self, seq: int) -> list[SmAgentFactsDelta]:
        """Load deltas from storage. Override in subclass."""
        return []

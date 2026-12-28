"""Frozen records that behave as `@dataclass(frozen=True)` without loading `dataclasses`.

`dataclasses` brings in `inspect`, `ast` and `dis`, which would slow down every hook call.
`dataclasses.asdict`, `fields` and `replace` still work on these records.

Copyright (c) badoncadonks.
"""

from __future__ import annotations

from typing import Any


class _Fields:
    """The field list `dataclasses` looks for, made when something asks for it."""

    def __get__(self, _record: Any, owner: Any) -> dict[str, Any]:
        import dataclasses

        rows = [(n, owner.__annotations__[n], *([dataclasses.field(default=owner.__dict__[n])] if n in owner.__dict__ else [])) for n in owner.__match_args__]
        made: dict[str, Any] = dataclasses.make_dataclass(owner.__name__, rows, frozen=True).__dataclass_fields__
        return made


class Record:
    __match_args__: tuple[str, ...] = ()
    __dataclass_fields__ = _Fields()

    def _values(self) -> tuple[Any, ...]:
        return tuple(getattr(self, name) for name in self.__match_args__)

    def __repr__(self) -> str:
        return f"{type(self).__qualname__}({', '.join(f'{n}={v!r}' for n, v in zip(self.__match_args__, self._values()))})"

    def __eq__(self, other: object) -> bool:
        if other.__class__ is not self.__class__:
            return NotImplemented
        return self._values() == other._values()  # type: ignore[attr-defined]

    def __hash__(self) -> int:
        return hash(self._values())

    def __setattr__(self, name: str, value: Any) -> None:
        from dataclasses import FrozenInstanceError

        raise FrozenInstanceError(f"cannot assign to field {name!r}")

    def __delattr__(self, name: str) -> None:
        from dataclasses import FrozenInstanceError

        raise FrozenInstanceError(f"cannot delete field {name!r}")

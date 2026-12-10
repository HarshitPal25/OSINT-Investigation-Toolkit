"""Base interface, execution context, and registry for OSINT modules."""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import ClassVar, overload

from osint_toolkit.config import Settings
from osint_toolkit.http import HttpClient
from osint_toolkit.models import ModuleResult, ModuleStatus, Target, TargetType, utc_now

logger = logging.getLogger(__name__)


@dataclass(slots=True)
class ModuleContext:
    """Shared runtime context passed to every module invocation."""

    settings: Settings
    http_client: HttpClient
    passive_only: bool = False
    allow_private: bool = False
    resolve_subdomains: bool = False


class BaseModule(ABC):
    """Abstract base class that all OSINT investigation modules implement."""

    name: ClassVar[str] = ""
    supported_targets: ClassVar[Sequence[TargetType]] = ()

    @classmethod
    def supports(cls, target_type: TargetType | str) -> bool:
        """Return True if this module supports the given target type."""
        normalized = TargetType(target_type)
        return normalized in {TargetType(item) for item in cls.supported_targets}

    @abstractmethod
    def run(self, target: Target, ctx: ModuleContext) -> ModuleResult:
        """Collect OSINT findings for `target` using `ctx`."""

    def execute(self, target: Target, ctx: ModuleContext) -> ModuleResult:
        """Run the module with standard error isolation and status normalization."""
        started_at = utc_now()

        if not self.supports(target.type):
            return ModuleResult(
                module=self.name or self.__class__.__name__,
                status=ModuleStatus.ERROR,
                errors=[
                    f"Module '{self.name}' does not support target type '{target.type}'."
                ],
                started_at=started_at,
                finished_at=utc_now(),
            )

        try:
            result = self.run(target, ctx)
        except Exception as exc:
            logger.exception("Module '%s' failed for target '%s'", self.name, target.value)
            return ModuleResult(
                module=self.name or self.__class__.__name__,
                status=ModuleStatus.ERROR,
                errors=[f"{type(exc).__name__}: {exc}"],
                started_at=started_at,
                finished_at=utc_now(),
            )

        updates: dict[str, object] = {}
        if result.finished_at is None:
            updates["finished_at"] = utc_now()

        if result.errors and result.status == ModuleStatus.OK:
            has_data = bool(result.findings or result.entities or result.relationships)
            updates["status"] = ModuleStatus.PARTIAL if has_data else ModuleStatus.ERROR

        return result.model_copy(update=updates) if updates else result


class ModuleRegistry:
    """Registry storing available BaseModule subclasses by module name."""

    def __init__(self) -> None:
        self._modules: dict[str, type[BaseModule]] = {}

    def register[TModule: BaseModule](self, module_cls: type[TModule]) -> type[TModule]:
        """Validate and register a BaseModule subclass."""
        if not isinstance(module_cls, type) or not issubclass(module_cls, BaseModule):
            raise TypeError(f"{module_cls!r} must inherit from BaseModule.")
        if module_cls is BaseModule:
            raise TypeError("Cannot register BaseModule directly.")

        name = getattr(module_cls, "name", "").strip()
        if not name:
            raise ValueError(f"Module {module_cls.__name__} must define a non-empty 'name'.")

        supported = getattr(module_cls, "supported_targets", ())
        if not supported:
            raise ValueError(
                f"Module {module_cls.__name__} must define at least one supported target."
            )
        # Validate target types eagerly at registration time.
        for item in supported:
            TargetType(item)

        existing = self._modules.get(name)
        if existing is not None and existing is not module_cls:
            raise ValueError(
                f"Module name '{name}' is already registered by {existing.__name__}."
            )

        self._modules[name] = module_cls
        return module_cls

    def unregister(self, name: str) -> None:
        """Remove a module by name if present."""
        self._modules.pop(name, None)

    def get(self, name: str) -> type[BaseModule]:
        """Look up a registered module class by name."""
        if name not in self._modules:
            raise KeyError(f"No module registered with name '{name}'.")
        return self._modules[name]

    def all(self) -> list[type[BaseModule]]:
        """Return all registered module classes in registration order."""
        return list(self._modules.values())

    def for_target(self, target_type: TargetType | str) -> list[type[BaseModule]]:
        """Return registered module classes supporting `target_type`."""
        normalized = TargetType(target_type)
        return [cls for cls in self._modules.values() if cls.supports(normalized)]

    def run(self, name: str, target: Target, ctx: ModuleContext) -> ModuleResult:
        """Instantiate and safely execute a named module."""
        module_cls = self.get(name)
        return module_cls().execute(target, ctx)

    def run_for_target(self, target: Target, ctx: ModuleContext) -> list[ModuleResult]:
        """Instantiate and safely execute all modules matching `target.type`."""
        return [cls().execute(target, ctx) for cls in self.for_target(target.type)]


registry = ModuleRegistry()


@overload
def register_module[TModule: BaseModule](target_or_cls: type[TModule]) -> type[TModule]: ...


@overload
def register_module(
    target_or_cls: ModuleRegistry,
) -> Callable[[type[BaseModule]], type[BaseModule]]: ...


def register_module[TModule: BaseModule](
    target_or_cls: type[TModule] | ModuleRegistry | None = None,
) -> type[TModule] | Callable[[type[TModule]], type[TModule]]:
    """Decorator to register a BaseModule subclass with the default or custom registry."""
    if isinstance(target_or_cls, type):
        return registry.register(target_or_cls)

    target_registry = target_or_cls or registry

    def decorator(module_cls: type[TModule]) -> type[TModule]:
        return target_registry.register(module_cls)

    return decorator

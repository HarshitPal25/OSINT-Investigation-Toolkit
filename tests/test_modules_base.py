"""Tests for BaseModule, ModuleContext, ModuleRegistry, and error isolation."""

from __future__ import annotations

import pytest

from osint_toolkit.config import Settings
from osint_toolkit.http import HttpClient
from osint_toolkit.models import (
    Finding,
    ModuleResult,
    ModuleStatus,
    Target,
    TargetType,
)
from osint_toolkit.modules.base import (
    BaseModule,
    ModuleContext,
    ModuleRegistry,
    register_module,
    registry,
)


def _make_context(*, passive_only: bool = False) -> ModuleContext:
    settings = Settings(_env_file=None)
    http_client = HttpClient(settings=settings, min_interval=0.0, sleep_fn=lambda _: None)
    return ModuleContext(
        settings=settings,
        http_client=http_client,
        passive_only=passive_only,
    )


def test_dummy_module_registers_and_runs_through_registry() -> None:
    """A dummy module registered via @register_module runs through the registry."""
    test_registry = ModuleRegistry()

    @register_module(test_registry)
    class DummyDomainModule(BaseModule):
        name = "dummy.domain"
        supported_targets = (TargetType.DOMAIN,)

        def run(self, target: Target, ctx: ModuleContext) -> ModuleResult:
            return ModuleResult(
                module=self.name,
                status=ModuleStatus.OK,
                findings=[
                    Finding(
                        module=self.name,
                        category="smoke",
                        title=f"Checked {target.value}",
                        data={"passive_only": ctx.passive_only},
                    )
                ],
            )

    ctx = _make_context(passive_only=True)
    try:
        results = test_registry.run_for_target(
            Target(type=TargetType.DOMAIN, value="Example.COM"),
            ctx,
        )
    finally:
        ctx.http_client.close()

    assert len(results) == 1
    result = results[0]
    assert result.module == "dummy.domain"
    assert result.status == ModuleStatus.OK
    assert result.finished_at is not None
    assert result.findings[0].title == "Checked example.com"
    assert result.findings[0].data == {"passive_only": True}


def test_bare_register_module_decorator_uses_global_registry() -> None:
    """@register_module without parentheses registers in the default global registry."""

    @register_module
    class GlobalDummyModule(BaseModule):
        name = "test.global_dummy"
        supported_targets = (TargetType.IP,)

        def run(self, target: Target, ctx: ModuleContext) -> ModuleResult:
            return ModuleResult(module=self.name, status=ModuleStatus.OK)

    ctx = _make_context()
    try:
        assert registry.get("test.global_dummy") is GlobalDummyModule
        result = registry.run("test.global_dummy", Target(type=TargetType.IP, value="1.1.1.1"), ctx)
        assert result.status == ModuleStatus.OK
    finally:
        registry.unregister("test.global_dummy")
        ctx.http_client.close()


def test_uncaught_exception_becomes_error_module_result() -> None:
    """An uncaught exception inside run() never crashes the runner."""
    test_registry = ModuleRegistry()

    @register_module(test_registry)
    class FailingModule(BaseModule):
        name = "dummy.failing"
        supported_targets = (TargetType.DOMAIN,)

        def run(self, target: Target, ctx: ModuleContext) -> ModuleResult:
            raise RuntimeError("simulated upstream failure")

    ctx = _make_context()
    try:
        result = test_registry.run(
            "dummy.failing",
            Target(type=TargetType.DOMAIN, value="example.com"),
            ctx,
        )
    finally:
        ctx.http_client.close()

    assert result.module == "dummy.failing"
    assert result.status == ModuleStatus.ERROR
    assert result.finished_at is not None
    assert result.errors == ["RuntimeError: simulated upstream failure"]


def test_errors_with_findings_normalize_status_to_partial() -> None:
    """Returning findings alongside errors updates OK status to PARTIAL."""

    class PartialModule(BaseModule):
        name = "dummy.partial"
        supported_targets = (TargetType.IP,)

        def run(self, target: Target, ctx: ModuleContext) -> ModuleResult:
            return ModuleResult(
                module=self.name,
                status=ModuleStatus.OK,
                findings=[Finding(module=self.name, category="ptr", title="PTR found")],
                errors=["RDAP timed out"],
            )

    ctx = _make_context()
    try:
        result = PartialModule().execute(Target(type=TargetType.IP, value="1.1.1.1"), ctx)
    finally:
        ctx.http_client.close()

    assert result.status == ModuleStatus.PARTIAL
    assert len(result.findings) == 1
    assert result.errors == ["RDAP timed out"]


def test_unsupported_target_type_returns_error_on_execute() -> None:
    """Calling execute() with an unsupported target produces an ERROR result."""

    class FileOnlyModule(BaseModule):
        name = "dummy.file_only"
        supported_targets = (TargetType.FILE,)

        def run(self, target: Target, ctx: ModuleContext) -> ModuleResult:
            return ModuleResult(module=self.name)

    ctx = _make_context()
    try:
        result = FileOnlyModule().execute(Target(type=TargetType.DOMAIN, value="example.com"), ctx)
    finally:
        ctx.http_client.close()

    assert result.status == ModuleStatus.ERROR
    assert "does not support target type" in result.errors[0]


def test_registry_rejects_invalid_and_duplicate_modules() -> None:
    """ModuleRegistry validates inheritance, name, supported_targets, and uniqueness."""
    test_registry = ModuleRegistry()

    with pytest.raises(TypeError):
        test_registry.register(BaseModule)

    class MissingNameModule(BaseModule):
        supported_targets = (TargetType.DOMAIN,)

        def run(self, target: Target, ctx: ModuleContext) -> ModuleResult:
            return ModuleResult(module="x")

    with pytest.raises(ValueError):
        test_registry.register(MissingNameModule)

    class MissingTargetsModule(BaseModule):
        name = "no_targets"

        def run(self, target: Target, ctx: ModuleContext) -> ModuleResult:
            return ModuleResult(module=self.name)

    with pytest.raises(ValueError):
        test_registry.register(MissingTargetsModule)

    @register_module(test_registry)
    class FirstModule(BaseModule):
        name = "dup_name"
        supported_targets = (TargetType.DOMAIN,)

        def run(self, target: Target, ctx: ModuleContext) -> ModuleResult:
            return ModuleResult(module=self.name)

    class SecondModule(BaseModule):
        name = "dup_name"
        supported_targets = (TargetType.IP,)

        def run(self, target: Target, ctx: ModuleContext) -> ModuleResult:
            return ModuleResult(module=self.name)

    with pytest.raises(ValueError):
        test_registry.register(SecondModule)

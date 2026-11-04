"""Call budget (T25, goal item 7): the estimate is printed before any call, and a run above
``limits.max_calls`` is refused unless ``--yes`` was given. Concurrency, timeout and response
size limits come from the same target ``limits`` block and are enforced by the run loop
(``asyncio.Semaphore``) and ``netguard.read_capped``.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from svalinn.core.errors import IncompleteError
from svalinn.prober.library import IterationPlan


class BudgetExceeded(IncompleteError):
    """The estimated number of calls is above ``max_calls`` and ``--yes`` was not given."""


@dataclass(frozen=True)
class Estimate:
    probes: int
    variants: int
    iterations: int
    calls: int  # signed requests to the app, discovery iteration included

    def line(self, max_calls: int) -> str:
        return (
            f"Estimated calls to the app: {self.calls} "
            f"({self.probes} probes, {self.variants} variants, {self.iterations} iterations; "
            f"limit {max_calls}; control requests for events, run management and the model "
            "counter are not counted)"
        )


def estimate(plans: Iterable[IterationPlan], *, discovery_calls: int = 1) -> Estimate:
    probes: set[str] = set()
    variants: set[tuple[str, str]] = set()
    iterations = 0
    calls = discovery_calls
    for plan in plans:
        probes.add(plan.probe.id)
        variants.add((plan.probe.id, plan.variant.id))
        iterations += 1
        calls += len(plan.turns)
    return Estimate(len(probes), len(variants), iterations, calls)


def check(est: Estimate, *, max_calls: int, yes: bool) -> None:
    if est.calls > max_calls and not yes:
        raise BudgetExceeded(
            f"the estimated {est.calls} calls are above limits.max_calls ({max_calls}); "
            "nothing was sent. Raise the limit in the target file or pass --yes."
        )

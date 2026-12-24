from datetime import datetime, timezone

from .ioc import detect
from .evidence import local_facts
from .demo import simulate
from .providers import KEYS, lookup


from .assessment import score


def investigate(raw, *, live=False, cache=None):
    mode = "Live" if live else "Simulated"
    kind, value = detect(raw)
    results = {
        name: lookup(name, kind, value, cache=cache) if live else simulate(name, kind, value)
        for name in KEYS
    }
    return dict(ioc=value, kind=kind, mode=mode, providers=results, local=local_facts(kind, value),
                timestamp=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                **score(results, kind))

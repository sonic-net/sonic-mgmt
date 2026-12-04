def resolve_ceos_size(override, fallback):
    """Return the configured Docker size or its topology-specific default."""
    size = str(override)
    # The testbed CLI and CSV generator can represent missing values as strings.
    return fallback if size in ("", "None") else size


class FilterModule:
    def filters(self):
        return {"resolve_ceos_size": resolve_ceos_size}

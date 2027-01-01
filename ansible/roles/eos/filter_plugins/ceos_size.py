import re

from ansible.errors import AnsibleFilterError


def _size_or_default(override, fallback):
    size = str(override).strip()
    return fallback if size in ("", "None") else size


def _size_in_bytes(size, setting):
    match = re.fullmatch(r"([0-9]+)([BKMGTP]?)", size.upper())
    if not match or int(match[1]) == 0:
        raise AnsibleFilterError(
            "{} must be a positive Docker size (e.g. 40G); got {!r}".format(setting, size)
        )
    return int(match[1]) * 1024 ** "BKMGTP".index(match[2] or "B")


def resolve_ceos_sizes(memory_override, swap_override, converged):
    """Resolve and validate the Docker limits used for both start and recovery."""
    memory = _size_or_default(memory_override, "10G" if converged else "2G")
    memory_swap = _size_or_default(swap_override, "20G" if converged else "4G")
    memory_bytes = _size_in_bytes(memory, "custom_vm_mem_size")
    if memory_swap.lower() in ("-1", "unlimited"):
        memory_swap = "-1"
    elif _size_in_bytes(memory_swap, "custom_vm_mem_swap_size") < memory_bytes:
        raise AnsibleFilterError(
            "cEOS memory+swap limit ({}) cannot be smaller than memory ({}); "
            "set custom_vm_mem_swap_size to at least {} or to 'unlimited'.".format(
                memory_swap, memory, memory
            )
        )
    return {"memory": memory, "memory_swap": memory_swap}


class FilterModule:
    def filters(self):
        return {"resolve_ceos_sizes": resolve_ceos_sizes}

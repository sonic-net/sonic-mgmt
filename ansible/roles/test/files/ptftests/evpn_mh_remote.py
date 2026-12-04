"""EVPN-MH PTF platform wrapper with the topology backplane enabled."""

from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


# PTF loads a platform by filename without necessarily adding its directory
# to sys.path.  Resolve SONiC's adjacent platform explicitly in either order.
_remote_spec = spec_from_file_location(
    "_evpn_mh_sonic_remote", Path(__file__).with_name("remote.py"))
remote = module_from_spec(_remote_spec)
_remote_spec.loader.exec_module(remote)


def platform_config_update(config):
    """Delegate to SONiC's remote platform with backplane discovery enabled.

    Keeping the option in the platform hook makes port discovery independent
    of whether a particular PTF release imports tests before or after it loads
    the selected platform module.
    """
    config["need_backplane"] = True
    remote.platform_config_update(config)

#!/usr/bin/python
"""Script to modify a COPP configuration to follow a specified rate limit.

This is used by the COPP tests to reduce the rate limit below that of the
PTF host's sending rate.

Example:
    python update_copp_config.py <rate limit in pps> <input file> <output file> [--config-format app_db|config_db]
        [--asic-type <asic>] [--neighbor-miss-trap-supported] [--isolate-macsec]
    python update_copp_config.py 600 /tmp/copp_config.json /tmp/new_copp_config.json --config-format app_db

Note:
    Historically, there was a 00-copp.config.json file in the SWSS docker that specified
    the parameters for each trap group like so:

    [
        "COPP_TABLE:default": {
            "cir": "600",
            "cbs": "600",
            ...
        },
        "COPP_TABLE:trap.group.bgp.lacp": {
            ...
        },
        ...
    ]

    This is the "app_db" format used for 202006 images and earlier.

    In newer SONiC versions, there is a copp_cfg.json file on the host that specifies the parameters
    for each trap group like so:

    {
        "COPP_GROUP": {
            "default": {
                "cir":"600",
                "cbs":"600",
                ...
            },
            "queue4_group1": {
                ...
            },
            ...
        },
        ...
    }

    This is the "config_db" format used for 202012 images and later (including the master branch).
"""
import argparse
import json

EAPOL_TRAP_ID = "eapol"
MACSEC_TRAP_GROUP = "queue4_group_macsec"


def isolate_macsec_trap(copp_config):
    """Moves the trap that carries EAPOL into its own group so the test's floods cannot drop MKA frames.

    Call before the rate limit is applied, so the new group keeps the stock rate.
    """
    groups = copp_config.get("COPP_GROUP", {})
    for trap in copp_config.get("COPP_TRAP", {}).values():
        trap_ids = [t.strip() for t in trap.get("trap_ids", "").split(",")]
        if EAPOL_TRAP_ID in trap_ids and trap.get("trap_group") in groups:
            groups[MACSEC_TRAP_GROUP] = dict(groups[trap["trap_group"]])
            trap["trap_group"] = MACSEC_TRAP_GROUP
            return
    raise ValueError("No COPP_TRAP with trap_ids '{}' and a known trap_group to isolate".format(EAPOL_TRAP_ID))


def generate_limited_pps_config(pps_limit, input_config_file, output_config_file, config_format="app_db", asic_type="",
                                neighbor_miss_trap_supported=False, isolate_macsec=False):
    """Modifies a COPP config to use the specified rate limit.

    Notes:
        This only affects COPP policies that enforce a rate limit. Other
        policies are left alone, and so is the MACsec group when isolate_macsec is set.

    Args:
        pps_limit (int): The rate limit to enforce expressed in PPS (packets-per-second)
        input_config_file (str): The name of the file containing the initial config
        output_config_file (str): The name of the file to output the modified config
        config_format (str): The format of the input COPP config file
        asic_type (str): The ASIC type of the DUT
        neighbor_miss_trap_supported (bool): Keep the neighbor_miss group (queue1_group3) at its stock rate
        isolate_macsec (bool): Move the EAPOL trap into its own group at the stock rate (config_db format only)

    """

    with open(input_config_file) as input_stream:
        copp_config = json.load(input_stream)

    if isolate_macsec:
        if config_format != "config_db":
            raise ValueError("MACsec trap isolation needs the config_db format")
        isolate_macsec_trap(copp_config)

    if config_format == "app_db":
        trap_groups = copp_config
    elif config_format == "config_db":
        trap_groups = [{x: y} for x, y in list(copp_config["COPP_GROUP"].items())]
    else:
        raise ValueError("Invalid config format specified")

    for trap_group in trap_groups:
        for tg, group_config in list(trap_group.items()):
            # Notes:
            # CIR (committed information rate) - bandwidth limit set by the policer
            # CBS (committed burst size) - largest burst of packets allowed by the policer
            #
            # Setting these two values to pps_limit restricts the policer to allowing exactly
            # that number of packets per second, which is what we want for our tests.
            # For queue4_group3 and queue3_group1, use the default value in copp
            # configuration as this is lower than 600 PPS
            if tg == MACSEC_TRAP_GROUP:
                continue
            if tg in ("queue4_group3", "queue3_group1"):
                if asic_type in ("cisco", "cisco-8000"):
                    group_config["cir"] = "600"
                    group_config["cbs"] = "600"
                else:
                    continue
            else:
                # queue1_group3 is used by neighbor_miss trap.
                # test_copp.py tests the neighbor_miss trap with default CBS/CIR
                # values on platforms that support it.
                # Cisco-8000 HW policer granularity requires CIR=600 for accurate metering.
                if tg == "queue1_group3":
                    if neighbor_miss_trap_supported:
                        if asic_type in ("cisco", "cisco-8000"):
                            group_config["cir"] = "600"
                            group_config["cbs"] = "600"
                        continue
                if "cir" in group_config:
                    group_config["cir"] = pps_limit
                if "cbs" in group_config:
                    group_config["cbs"] = pps_limit

    with open(output_config_file, "w+") as output_stream:
        json.dump(copp_config, output_stream)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Limit the COPP policers to a given rate for the COPP tests.")
    parser.add_argument("pps_limit")
    parser.add_argument("input_config_file")
    parser.add_argument("output_config_file")
    parser.add_argument("--config-format", choices=["app_db", "config_db"], default="app_db")
    parser.add_argument("--asic-type", default="")
    parser.add_argument("--neighbor-miss-trap-supported", action="store_true")
    parser.add_argument("--isolate-macsec", action="store_true")
    args = parser.parse_args()

    generate_limited_pps_config(args.pps_limit, args.input_config_file, args.output_config_file,
                                args.config_format, args.asic_type,
                                args.neighbor_miss_trap_supported, args.isolate_macsec)

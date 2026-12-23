# BMC CPLD Firmware Update and Recovery Test Plan

## Definitions and Abbreviations

| Term | Description |
|------|-------------|
| BMC | Baseboard Management Controller |
| CPLD | Complex Programmable Logic Device |
| JTAG | IEEE 1149.1 serial interface used for in-system device programming |
| `fwutil` | SONiC command-line utility for reporting and updating component firmware |
| VME image | A `.vme` file that `ispvme` uses to program one or more CPLDs on the JTAG chain |

## Overview

Switch CPLDs control power sequencing, thermal management and fan control. A faulty CPLD image can prevent the switch host from booting and leave the host unable to run its own firmware tools.

The BMC runs in a separate power domain and has its own JTAG connection to the switch CPLDs. SONiC BMC can use `fwutil` to program them during a routine update or to recover a switch whose host cannot boot. The programmed image takes effect after a full system AC power cycle.

## Summary

Use a SONiC BMC with JTAG access to the switch CPLDs. Run the commands on the BMC unless a step specifies the switch host. For upgrades, use two images approved for the board with different `CPLD1` revisions. Start on the older revision and leave the newest revision active. Save the original `platform_components.json` and restore it after each test that changes it.

| Case | Scenario | Expected result |
|------|----------|-----------------|
| 1 | Install an image by path | The BMC and host report the target revision after activation. |
| 2 | Update from the current image configuration | The configured image takes effect after activation. |
| 3 | Update the active revision | The default command skips programming and `-f` programs the image. |
| 4 | Supply invalid input | The command fails and leaves the running system unchanged. |
| 5 | Recover a host that cannot boot (manual) | The host boots with the recovered CPLD firmware. |
| 6 | Inspect syslog and techsupport | The log records the operation and the dump reports the active revision. |

## Test Cases

### Test Case 1. CPLD Firmware Update via `fwutil install`

1. Run `fwutil show status` on the BMC and switch host and record all CPLD versions.
2. Run `fwutil install chassis component CPLD1 fw <path-to-image.vme> -y` and verify success and a warning that activation requires a full system power cycle.
3. Verify that both sides still report the original versions.
4. Perform a full system AC power cycle and verify that the host boots and its critical services start.
5. Run `fwutil show status` on both sides and verify that `CPLD1` reports the target version and all CPLD versions agree.

### Test Case 2. CPLD Firmware Update via `fwutil update`

1. Record the CPLD versions on the BMC and switch host with `fwutil show status`.
2. Stage the target `.vme` file on the BMC and set the `firmware` path and `version` for `CPLD1` in the current image's `platform_components.json`.
3. Run `fwutil update chassis component CPLD1 fw -y` and verify success and a warning that activation requires a full system power cycle.
4. Perform a full system AC power cycle and verify that the host boots and its critical services start.
5. Run `fwutil show status` on both sides and verify that `CPLD1` reports the configured version and all CPLD versions agree.

### Test Case 3. Same-Version Update

1. Record the active `CPLD1` version, the switch host boot ID and the BMC's `GP_JTAG_BMC_CPLD_BURN_EN_L` value.
2. Configure `CPLD1` in `platform_components.json` with the active image's path and version.
3. Run `fwutil update chassis component CPLD1 fw -y` with each option below and verify the result.
4. Verify that the CPLD version, host boot ID and burn-enable value remain unchanged.

| Additional option | Expected result |
|-------------------|-----------------|
| None | The command reports `up-to-date` and skips programming. |
| `-f` | The command warns that activation requires a power cycle and syslog records a new successful update for this image. |

### Test Case 4. Reject Invalid CPLD Firmware Input

1. Record the active `CPLD1` version and the switch host boot ID.
2. Run `fwutil install chassis component CPLD1 fw <path> -y` for each input below.
3. Verify a nonzero exit code, `Firmware install failed` in the command output and a failure entry for the file in syslog.
4. After each attempt, verify that the active version and host boot ID are unchanged and `GP_JTAG_BMC_CPLD_BURN_EN_L` is `1`.

| Input | Property under test |
|-------|---------------------|
| A file with a `.bin` extension | Unsupported file extension |
| A `.vme` file with an invalid VME header | Invalid file contents |

### Test Case 5. Recover a Switch Host That Cannot Boot (Manual)

Use a recovery test system with a known CPLD fault that prevents the switch host from starting.

1. Confirm that the BMC is reachable and the switch host cannot boot.
2. Run `fwutil install chassis component CPLD1 fw <known-good-image.vme> -y` and verify success and the activation warning.
3. Perform a full system AC power cycle and verify that the host boots and its critical services start.
4. Run `fwutil show status` on both sides and verify that the recovered CPLD versions match the expected versions.

### Test Case 6. Verify Syslog and Techsupport

1. Run `fwutil show status` and `show techsupport` on the BMC and verify that `dump/fwutil.status` in the archive contains the active `CPLD1` version.
2. During case 1 or 2, check `show logging` before the power cycle and verify that syslog records the operation, component, image path and successful completion.
3. After activation, repeat step 1 and verify that the dump contains the target version.

## Limitations

- A single VME file can program multiple CPLDs on the JTAG chain. Selecting `CPLD1` does not restrict programming to that device.
- The AST2700 BMC cannot extract a version from a bare VME file. The same-version check uses the explicit `version` in `platform_components.json`. A different version can be older or newer.
- Host-side checks require a reachable switch host. The recovery case requires a separate manual setup.

## Related Documents

| Document | Link |
|----------|------|
| SONiC fwutil HLD | [fwutil.md](https://github.com/sonic-net/SONiC/blob/master/doc/fwutil/fwutil.md) |
| Support BMC HLD | [PR #2062](https://github.com/sonic-net/SONiC/pull/2062) |
| SONiC BMC platform management and monitoring | [PR #2215](https://github.com/sonic-net/SONiC/pull/2215) |
| SONiC BMC CPLD firmware recovery | [PR #30335](https://github.com/sonic-net/sonic-buildimage/pull/30335) |
| BMC High-Level Test Plan | [BMC-high-level-test-plan.md](BMC-high-level-test-plan.md) |
| BMC Firmware Upgrade Test Plan | [PR #26148](https://github.com/sonic-net/sonic-mgmt/pull/26148) |
| BMC Firmware Flavor Support Test Plan | [BMC-firmware-flavor-support-test-plan.md](BMC-firmware-flavor-support-test-plan.md) |
| FWUtil Test Plan (generic) | [FWUtil-test-plan.md](../FWUtil-test-plan.md) |

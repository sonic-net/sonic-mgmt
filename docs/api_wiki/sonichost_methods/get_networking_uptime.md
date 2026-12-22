# get_networking_uptime

- [Overview](#overview)
- [Examples](#examples)
- [Arguments](#arguments)
- [Expected Output](#expected-output)

## Overview
Returns time since `networking` service started on the host.

## Examples
```
def test_fun(duthosts, rand_one_dut_hostname):
    duthost = duthosts[rand_one_dut_hostname]

    time_since_networking = duthost.get_networking_uptime()
```

## Arguments
Takes no arguments.

## Expected Output
Returns a nonnegative `datetime.timedelta` representing the time since the `networking` service started, measured using the DUT's monotonic clock.

If the duration cannot be calculated, the method logs an error and returns `None`. This includes missing or invalid timestamp data and failures to read the DUT's current monotonic clock.

Errors querying the `networking` service properties propagate to the caller.

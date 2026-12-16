# Sliver Crackstation

GPU accelerated password cracking integration for Sliver C2

[![Build Check](https://github.com/sliverarmory/sliver-crackstation/actions/workflows/build-check.yml/badge.svg)](https://github.com/sliverarmory/sliver-crackstation/actions/workflows/build-check.yml)

## Host monitoring

A compatible Sliver server can receive one reading per second while this
host is connected, including when idle. Monitoring is enabled by default.
Use `connect --disable-host-metrics` to opt out, or add
`--disable-host-metrics` to `connect.args` in the YAML configuration.
A server that does not negotiate monitoring receives no readings. Multiple
connections share a single sampler.

Readings cover **all workloads on this host**. They include CPU utilization,
RAM usage, disk and network rates and up to 16 physical GPUs. The sampler
does not collect process lists, job information or packet contents.
GPU sensors depend on the platform and driver.

| Platform | GPU source |
| --- | --- |
| Linux | DRM and hwmon in sysfs for AMD, Intel and NVIDIA. NVIDIA driver counters take precedence when available. |
| Windows | NVIDIA driver counters via the installed `nvidia-smi.exe` utility. |
| macOS | Apple GPU utilization and shared memory in use via IOKit on Apple silicon. |

NVIDIA counters on Linux and Windows use the driver's `nvidia-smi` in
standard install locations. Available sensors can include utilization,
memory, temperature, power, fan speed and clocks. AMD APUs may report
combined CPU and GPU power. Missing readings are omitted. A GPU probe
timeout does not prevent CPU, RAM, disk or network reporting.

The server retains at most 15 minutes in memory. The gRPC methods
`GetHostMetrics` and `WatchHostMetrics` accept `IncludeGPU` and
`IncludeHistory` for the initial snapshot. Timestamps come from the server.

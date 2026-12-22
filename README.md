# SCION Path Selection: Network Security Project

**Course:** Network Security, ETH Zurich, 2026  
**Instructor:** Prof. Adrian Perrig & Dr. Piet De Vaere

## Overview

This project implements a SCION client application that exercises advanced path-selection features of the [SCION](https://www.scion.org/) next-generation internet architecture. The client connects to remote verifier endpoints and demonstrates correct selection of paths according to a variety of policy criteria.

### Features implemented

| Test | Description |
|------|-------------|
| 01 | **Basic connectivity**: establish a SCION UDP connection over the first available path |
| 02 | **Multipath**: iterate over disjoint paths in sequence as requested by the verifier |
| 10 | **Minimize carbon intensity**: choose the path with the lowest aggregate carbon-intensity metadata, breaking ties by fewest unknown segments |
| 11 | **Maximize bandwidth under bounded latency**: select the path with the highest bottleneck bandwidth among those whose total latency satisfies a hard bound returned at runtime |
| 12 | **Geofencing**: select the path that satisfies geofencing rules such as path included in listed countries or excluded from list of countries| 
| 20 | **EPIC + hidden paths**: prefer EPIC-capable paths; fall back gracefully when none are available; fetch hidden paths from the daemon |
| 30 | **FABRID connectivity**:  open a FABRID-protected connection using an unconstrained policy |
| 31 | **FABRID policy 1**: enforce a per-hop requiring routers manufactured by specific manufacturers|
| 32 | **FABRID policy 2**: enforce a policy that restricts paths to routers in ISD1 are manufactured by manufacturer A and all routers in ISD2 are manufactured by router B or C|
| 33 | **FABRID policy 3**: enforce a policy that restricts routers to support remote attestation and to have been manufactured by specific manufacturer in case they don't support attestation|
| 40 | **AS finder**: use raw SCION packet I/O to read the dataplane path header and reconstruct the AS-level path traversed by a received packet|
| 50 | **Mislabeled MTU**: find the one link whose MTU is announced wrongly in the path metadata. The MTU of a path in the path metadata is the smallest MTU of all links on the path when exactly one link can carry larger packets than announced|

---

## Repository layout

```
.
├── project/
│   └── main.go            # Client application (my solution)
├── lib/
│   └── structures.go      # Shared types ()
├── go.mod
└── go.sum
```

Everything else referenced below (verifier config, test topologies, build/run scripts,
VM setup, the `scion` submodule) was part of the course handout and has been removed.

---

## License

This repository contains a student project solution. The SCION submodule is subject to its own [Apache 2.0 license](https://github.com/netsec-ethz/scion/blob/master/LICENSE). The student code in `project/` and `lib/` is released under the [MIT License](LICENSE).
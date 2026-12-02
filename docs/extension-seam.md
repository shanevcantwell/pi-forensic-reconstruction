# Extension seam

A Pi extension is explicitly outside the v1 scope. This document records the boundary so later work can integrate without moving authority away from the source-first skill.

## Stable callable surface

A future integration may invoke `forensic_reconstruction.py` as a subprocess and consume documented exit codes, standard output, standard error, and version output. It may also open completed artifacts according to their independently versioned contracts.

The integration must not bypass:

- caller-supplied scope and output paths;
- the candidate disposition step;
- receipt and source-drift checks;
- staged publication and interrupted-publication detection;
- the v3 completion gate;
- fidelity and model-visibility qualifications.

## Authority remains in the repository root

`SKILL.md`, the Python scripts, schemas, and generated script metadata remain the v1 authorities. An integration should not copy the methodology table, fork validators, reinterpret status values, or create a second version source.

## No hidden service behavior

A future proposal must make any process lifetime, permissions, network access, telemetry, or upload behavior explicit. None exists in v1. An integration must not silently transmit evidence or write into the installed skill directory.

## Required future decision

Before extension implementation, write a new ADR covering distribution, trust boundaries, protocol versioning, user consent, evidence paths, update behavior, and parity tests against the script-first CLI. That decision is future work and is not authorized by the v1 repository.

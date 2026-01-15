# AIA-VT (Anonymous Artifact)

This repository contains the source code and implementation artifacts for **AIA-VT**, a hypervisor-assisted game cheat analysis framework.

## Repository Structure

*   **`hypervisor/`**: Contains the kernel-mode driver implementation (based on VivienneVMM). It implements the EPT (Extended Page Tables) hooking mechanism, breakpoint manager, and stack walking logic.
*   **`VT_Plugin/`**: The user-mode control application. It loads the driver, configures memory monitoring rules (Context-Aware Extraction), and processes raw trap logs.
*   **`Agent/`**: The Python-based Analysis Agent.
    *   `prompt_builder.py`: Generates LLM prompts incorporating the Game-Logic Weakness Taxonomy (GL-1 to GL-5) and Technique/Intent classifications.
    *   `ui_driver.py`: Implements heuristic user simulation (input automation).
    *   `surgical_lifter.py`: IDA Pro script for lifting functions in the active call chain.
    *   `context_enricher.py`: Utility for mapping raw memory addresses to semantic tags.

## Build Instructions

### Prerequisites
*   Windows 10/11 x64
*   Visual Studio 2019 or newer
*   Windows Driver Kit (WDK) 10
*   Python 3.8+ (for Agent scripts)
*   IDA Pro 7.5+ (optional, for surgical lifting)

### Compilation Steps

1.  **Build Driver (`hypervisor`)**:
    *   Open the solution file in `hypervisor/` directory.
    *   Select `Release` configuration and `x64` platform.
    *   Build the solution to generate `hypervisor.sys` (or equivalent driver file).

2.  **Build Control Application (`VT_Plugin`)**:
    *   Open the solution file in `VT_Plugin/` directory.
    *   Select `Release` configuration and `x64` platform.
    *   Build the solution to generate `VT_Plugin.exe`.

### Running the Agent
The agent components are Python scripts and do not require compilation.
```bash
cd Agent
python agent_main.py
```

## Note for Reviewers
This code is provided for artifact evaluation purposes. All personal identifiers have been scrubbed to maintain anonymity.

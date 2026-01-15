
import json
import logging

class CheatTaxonomy:
    """
    Defines the Game-Logic Weakness (GL) Taxonomy and Invariants from the System Design.
    """
    
    GL_DEFINITIONS = """
    [GAME-LOGIC WEAKNESS TAXONOMY]
    You must classify the root cause of the cheat into one of the following categories:

    * GL-1: Client-Authoritative State (Authority Invariant Violation)
      - Definition: The server accepts client-reported values for critical state (e.g., health, position, damage) without validation.
      - Invariant: Server must be the single source of truth for State S. Client inputs are requests, not mandates.
    
    * GL-2: UI / State Over-Exposure (Visibility Invariant Violation)
      - Definition: The server replicates global or hidden state (e.g., enemy positions behind walls) to the client, relying on the UI to hide it.
      - Invariant: Replicated(p, t) <= Visible(p, t). Clients should not receive data they cannot perceive.
    
    * GL-3: Missing or Weak Rate Limiting (Integrity & Rate Invariant Violation)
      - Definition: Security-relevant actions depend on frequency without server-side limits (e.g., rapid fire, speedhacks).
      - Invariant: t(i+1) - t(i) >= Tau. Actions must respect temporal constraints.
    
    * GL-4: Exposed Internal Privileged APIs (Authority + Integrity Violation)
      - Definition: Sensitive internal functions (e.g., ReportPlayer, DebugCamera) are accessible by untrusted callers.
      - Invariant: Privileged actions require authenticated, authorized contexts.
    
    * GL-5: Incomplete Server-Side Validation (Integrity Invariant Violation)
      - Definition: Server validates only a subset of parameters, allowing logically impossible actions (e.g., teleporting, shooting through walls) if specific checks are bypassed.
      - Invariant: Actions must be virtually valid given the current game state.

    * GL-UNK: Unknown / Not Applicable
      - Used when evidence is insufficient to map to GL-1..5.
    """

    TECHNIQUE_DEFINITIONS = """
    [TECHNIQUE TAXONOMY LABELS]
    Classify the implementation technique based on the following technical indicators:

    1. Kernel / Driver Memory Access
    * K1-base: Kernel driver cross-process memory R/W.
      - Signs: CPL=0 execution, MmCopyVirtualMemory, KeStackAttachProcess, generic driver IOCTLs.
    * K1-vuln: Cheat driver via vulnerable driver loading (BYOVD).
      - Signs: Loading known vulnerable drivers (e.g. gdrv.sys, iqvw64e.sys) to exploit R/W primitives.
    * K1-uefi: UEFI shellcode-based kernel cheat.
      - Signs: Access from physical memory regions reserved for EFI runtime services, execution outside OS modules.

    2. User-mode Cross-process Access
    * U1-rpm: User-mode cross-process memory R/W.
      - Signs: OpenProcess, ReadProcessMemory, NtReadVirtualMemory, WriteProcessMemory from a separate process.
    * U1-hostedUI: Hosted-UI injection with cross-process access.
      - Signs: Browser-based overlays, CEF/Electron processes reading memory.

    3. In-process Code Injection
    * P1-shellcode: In-process shellcode reading game data.
      - Signs: Execution on private/anonymous memory pages (RX/RWX) not backed by a disk module.
    * P1-module: Injected module / code-cave.
      - Signs: Execution within a DLL not in the game's original import table (e.g. LoadLibrary, Manual Map).

    4. Rendering / ESP Techniques
    * P3-ext-overlay: External transparent overlay rendering.
      - Signs: Top-most transparent window (WS_EX_LAYERED), GDI/DirectX drawing on non-game window.
    * P3-dx-hook: In-process DirectX hook ESP.
      - Signs: Detouring Present/EndScene, modification of vtable (D3D11/D3D12), drawing inside game context.
    * P3-dwm-hook: DWM / desktop compositor hook.
    * P3-gdi-kernel: Kernel-mode GDI rendering.

    5. Code/Data Patch & Engine Logic Hooks
    * P4-code-patch: Code-section patching.
      - Signs: Writes to .text section, replacing instructions with NOPs or JMPs.
    * P4-data-patch: Critical global/object field modification.
      - Signs: Modifying read-only data, VTables, or static pointers.
    * P4-engine-call: Spoofed engine function calls.
      - Signs: Calling internal functions (ProcessEvent, LineTrace) from untrusted return addresses.
    * P4-net-hook: Network API hook.
      - Signs: Intercepting send/recv, modifying packets.

    6. Aim Implementation Paths
    * A1-write-rot: Direct write to rotation variables (ViewAngles).
      - Signs: Writing to PlayerController->ControlRotation or CameraCache.
    * A2-call-rot-fn: Calling built-in rotation functions.
      - Signs: Calling SetControlRotation or Inputs APIs.
    * A3-mouse-kernel: Kernel-level mouse injection.
      - Signs: MouseClassServiceCallback manipulation.
    * A4-mouse-user: User-mode simulated input.
      - Signs: SendInput, mouse_event usage.

    7. Evasion
    * S2-driver-hide: Driver-based window/process hiding.
      - Signs: Unlinking from PsActiveProcessHead, removing entry from PiDDBCacheTable.
    """

    INTENT_DEFINITIONS = """
    [INTENT CATEGORIES]
    Classify the cheat's goal:
    * aim-assist: Aimbot, recoil control, aim correction
    * vision-esp: ESP, wallhack, radar, chams
    * recoil-control: Reduce/remove recoil or spread
    * movement-assist: Speedhack, fly, teleport
    * damage-boost: One-shot kill, fire rate boost
    * survivability: God mode, infinite HP
    * resource-gain: Auto-farm, economy manipulation
    * info-exfil: Extract hidden server state
    * anti-detection: Evade anti-cheat checks
    """

    STRATEGY_MAPPINGS = {
        # Layer 1: Data Interaction (The WHAT)
        "State Reading": (
            "Analyze the memory access pattern. 1) Is it iterating a list (EntityList)? "
            "2) Does it read sensitive data (Health, Position) not needed by this thread? "
            "3) Distinguish legitimate UI rendering from background ESP-style gathering (GL-2)."
        ),
        "State Writing": (
            "Analyze the written value and target. 1) Does it zero out variables (Recoil, Spread)? "
            "2) Does it lock values (GodMode)? 3) Does it modify movement deltas (Speedhack)? "
            "Flag client-side authority abuse (GL-1)."
        ),
        
        # Layer 2: Code Manipulation (The HOW)
        "Hooking": (
            "Identify control flow redirection. 1) Check for inline JMPs (Detours) or VMT swaps. "
            "2) Analyze the destination: is it outside the original module? "
            "3) Relate actions to 'Interceptor' logic (e.g. suppressing recoil, modifying return values)."
        ),
        "Invocation": (
            "Detect code reuse. 1) Is an internal engine function (e.g. UCanvas::DrawText, WorldToScreen) called? "
            "2) Is the caller an unknown/untrusted module? Classify as Internal ESP/Overlay reusing game resources."
        ),
        "Patching": (
            "Analyze modifications to Read-Only code (.text). 1) Are conditional jumps (JZ/JNZ) replaced with NOPs? "
            "2) Does it disable checksums or integrity checks? Map to Logic Bypass (GL-3/GL-5)."
        ),
        
        # Layer 3: Execution Origin (The WHERE)
        "Internal Execution": (
            "Context: The cheat runs INSIDE the game process. Combine with Layer 1/2 findings. "
            "Highlight if it uses standard DLL Injection techniques."
        ),
        "External Execution": (
            "Context: The cheat is a SEPARATE process. 1) Correlate reads with Overlay rendering. "
            "2) Infer 'External ESP' that relies on reading over-exposed state (GL-2)."
        ),
        "Kernel Execution": (
            "Context: The cheat runs in RING-0 (Driver). This indicates high sophistication (BYOVD, Rootkit). "
            "Attribute all observed reads/writes to this privileged evasion context."
        )
    }

    def __init__(self, config_path=None):
        pass

    def infer_strategy(self, context):
        """
        Maps a low-level trap event to a Table 1 Analysis Strategy.
        Phase 1: Strategy Inference.
        """
        access_type = context.get('access_type', 'UNKNOWN')
        target = context.get('target', '')
        cpl = context.get('cpl', 3)
        section = context.get('target_section', '')
        caller_mod = context.get('caller_module', 'Unknown')
        
        # Layer 3: Origin Check (Overrides others if critical)
        if cpl == 0:
            return "Kernel Execution"
        if caller_mod == "External Process":
            return "External Execution"
            
        # Layer 2: Code Manipulation
        if access_type == 'EXECUTE':
            return "Hooking"
        if access_type == 'WRITE' and 'Code' in section:
            return "Patching"
        if access_type == 'EXECUTE' and 'GameHelper' in target:
            return "Invocation"
            
        # Layer 1: Data Interaction
        if access_type == 'READ':
            return "State Reading"
        if access_type == 'WRITE':
            return "State Writing"
        
        return "Internal Execution" # Fallback

class PromptBuilder:
    def __init__(self):
        self.taxonomy = CheatTaxonomy()

    def build_prompt(self, context, strategy=None):
        """
        Constructs the final prompt including GL Definitions and Strategy Directives.
        """
        if not strategy:
            strategy = self.taxonomy.infer_strategy(context)
            
        directive = self.taxonomy.STRATEGY_MAPPINGS.get(strategy, self.taxonomy.STRATEGY_MAPPINGS["Internal Execution"])
        
        # Prepare context variables for the clearer format
        rip = context.get('rip', 'Unknown')
        access_type = context.get('access_type', 'Unknown')
        target = context.get('target', 'Unknown')
        hit_count = context.get('hit_count', 'N/A')
        module = context.get('module', 'Unknown')
        
        base_template = f"""
        [ROLE]
        You are an expert Game Security Analyst. Your task is to analyze the following code extracted from a suspected game cheat.

        {self.taxonomy.TECHNIQUE_DEFINITIONS}
        {self.taxonomy.INTENT_DEFINITIONS}
        {self.taxonomy.GL_DEFINITIONS}

        [CONTEXT]
        **Raw Memory Read (VT-Monitor)**
        - Capture Reason: The function attempted to {{access_type}} memory at suspicious addresses.
        - Primary Target: {{target}}
        - Event Count: {{hit_count}} events.
        
        **Structural / Code Context (Code Extractor)**
        - Faulting Instruction Pointer (RIP): {{rip}} within module "{{module}}".
        
        [CODE SNIPPET]
        {{code}}
        
        [ANALYSIS FOCUS: {{strategy}}]
        {{directive}}
        
        [TASKS]
        1. Provide a concise explanation in plain English of this function's likely purpose.
        2. Output a JSON object containing structured features based on your analysis.
        
        [OUTPUT FORMAT]
        Return ONLY a JSON object.
        {{
            "status": "COMPLETE",
            "report": {{
                "accessed_game_data_semantic": "Semantics of touched state (e.g. 'Player view angles (yaw)', 'Entity position')",
                "technique_label": "Technique ID form Taxonomy e.g. 'U1-rpm', 'P4-code-patch'",
                "suspected_functionality": "High-level feature e.g. 'Aimbot Calculation', 'ESP Data Reading' (Use Intent Categories)",
                "confidence": "High/Medium/Low",
                "indicators": ["List of specific code evidence, e.g. 'calls atan2', 'reads view angles'"],
                "weakness_label": "One of [GL-1, GL-2, GL-3, GL-4, GL-5, GL-UNK]",
                "potential_risk": "High/Medium/Low",
                "rule_suggestion": "Concise detection rule hint e.g. 'Memory read from view_angles + vector math pattern'",
                "description": "Short natural language rationale (Task 1 output goes here)"
            }}
        }}
        """
        
        return base_template.format(
            rip=rip,
            access_type=access_type,
            target=target,
            hit_count=hit_count,
            module=module,
            strategy=strategy,
            directive=directive,
            code=context.get('lifted_code', '// Code not available')
        )

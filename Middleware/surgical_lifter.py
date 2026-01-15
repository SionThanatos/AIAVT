import idc
import idaapi
import idautils
import ida_hexrays
import os
import sys

# [Context-Aware Surgical Lifter]
# This script implements the "Surgical Lifting" phase of the Context Extractor.
# Unlike the basic driver, it accepts a list of targets (Call Chain) and lifts all of them.

def lift_function(offset_in_dump, output_path):
    print(f"[*] Lifting function at offset: {hex(offset_in_dump)}")
    
    # 1. Wait for Analysis
    idaapi.auto_wait()
    
    # 2. Make Code
    idc.create_insn(offset_in_dump)
    idc.add_func(offset_in_dump)
    
    # 3. Decompile
    if not ida_hexrays.init_hexrays_plugin():
        print("[-] Hex-Rays not available")
        return False
        
    try:
        cfunc = ida_hexrays.decompile(offset_in_dump)
        if cfunc:
            sv = cfunc.get_pseudocode()
            import ida_lines
            source_code = "\n".join([ida_lines.tag_remove(line.line) for line in sv])
            
            with open(output_path, "w") as f:
                f.write(source_code)
            print(f"[+] Decompilation success -> {output_path}")
            return True
    except Exception as e:
        print(f"[-] Decompilation failed: {e}")
        return False

if __name__ == "__main__":
    print("[SCRIPT] Starting Surgical Lifter (Multi-Function Mode)...")
    
    try:
        # Env Args:
        # IDA_LIFT_TARGETS: Comma-separated list of function offsets (decimal or hex)
        # IDA_DUMP_BASE: Base address of the dump (hex/decimal)
        
        offset_str = os.environ.get("IDA_LIFT_TARGETS", "0")
        offsets = [int(x.strip(), 0) for x in offset_str.split(",") if x.strip()]
        
        base_str = os.environ.get("IDA_DUMP_BASE", "0")
        base_val = int(base_str, 0)
    except Exception as e:
        print(f"[SCRIPT] Arg Parse Error: {e}")
        offsets = []
        base_val = 0

    print(f"[SCRIPT] Params: Base={hex(base_val)}, Targets={offsets}")
    output_file_base = "decompiled_output" 

    if base_val != 0:
        print(f"[SCRIPT] Rebasing image to {hex(base_val)}...")
        idaapi.rebase_program(base_val, 0)
        idaapi.auto_wait() 
        
    success_count = 0
    for off in offsets:
        target_ea = base_val + off
        print(f"[SCRIPT] Processing Target: {hex(target_ea)}")
        
        # Output file per function: decompiled_output_<OFFSET>.c
        outfile = f"{output_file_base}_{hex(off)}.c"
        if lift_function(target_ea, outfile):
            success_count += 1
            
    if success_count > 0:
        print(f"[SCRIPT] Successfully lifted {success_count}/{len(offsets)} functions.")
        idc.qexit(0)
    else:
        print("[SCRIPT] No functions lifted.")
        idc.qexit(1)

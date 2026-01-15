import idc
import idaapi
import idautils
import ida_hexrays
import os
import sys

# Argument parsing (Passed via env var or file, simpler for IDA)
# We assume the binary is loaded at 0x0 or we need to rebase.
# For simplicity, we assume the DUMP is the Region containing the function.
# The 'RIP' is relative to the Dump Start.

def lift_function(offset_in_dump, output_path):
    print(f"[*] Lifting function at offset: {hex(offset_in_dump)}")
    
    # 1. Wait for Analysis
    idaapi.auto_wait()
    
    # 2. Make Code (Crucial for Raw Binary)
    # We try to create a function at the offset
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
            # [Fix] Remove IDA internal color tags
            import ida_lines
            source_code = "\n".join([ida_lines.tag_remove(line.line) for line in sv])
            
            with open(output_path, "w") as f:
                f.write(source_code)
            print("[+] Decompilation success")
            return True
    except Exception as e:
        print(f"[-] Decompilation failed: {e}")
        return False

if __name__ == "__main__":
    # Standard IPC: Read args from file 'lift_args.json' next to script
    # Or just hardcode for prototype
    
    # Simulating args:
    # ARGV[1] = Offset
    # ARGV[2] = Output Path
    
    # IDA script arguments are a bit tricky, relying on idc.ARGV
    
    # Read from Env
    try:
        offset_str = os.environ.get("IDA_LIFT_OFFSET", "0")
        offset_val = int(offset_str)
        
        base_str = os.environ.get("IDA_DUMP_BASE", "0")
        base_val = int(base_str)
    except:
        offset_val = 0
        base_val = 0

    print(f"[SCRIPT] Params: Base={hex(base_val)}, Offset={hex(offset_val)}")
    output_file = "decompiled_output.c"

    # [Rebasing Logic]
    # If base_val is set, we must Rebase the program memory to match original VM.
    # This aligns pointers and allows accurate decompilation.
    if base_val != 0:
        print(f"[SCRIPT] Rebasing image to {hex(base_val)}...")
        idaapi.rebase_program(base_val, 0)
        idaapi.auto_wait() # Wait for re-analysis
        
    # Calculate Final Target EA
    # After rebase, the code at offset X is now at Base+X
    target_ea = base_val + offset_val
    print(f"[SCRIPT] Final Decompile Target: {hex(target_ea)}")
    
    # Safe Exit
    try:
        if lift_function(target_ea, output_file):
            print("[SCRIPT] Work Done. Exiting...")
            idc.qexit(0)
        else:
            print("[SCRIPT] Work Failed. Exiting...")
            idc.qexit(1)
    except Exception as e:
        print(f"[SCRIPT] Exception: {e}")
        idc.qexit(2)

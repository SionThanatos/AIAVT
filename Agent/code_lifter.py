import os
import subprocess
import time
import logging

class CodeLifter:
    def __init__(self, ida_path="C:\\reverse\\IDA Professional 9.1\\idat.exe"):
        self.ida_path = ida_path
        self.logger = logging.getLogger("CodeLifter")

    def lift(self, dump_file, offset=0, base_addr=0):
        """
        Invokes IDA Pro to decompile the dumped binary.
        Returns the C pseudo-code as a string.
        """
        abs_dump_path = os.path.abspath(dump_file)
        script_path = os.path.abspath("Agent/ida_driver.py")
        output_path = "decompiled_output.c"

        # Check if files exist
        if not os.path.exists(abs_dump_path):
            self.logger.error(f"Dump file not found: {abs_dump_path}")
            return None

        # Command construction
        cmd = [
            self.ida_path,
            "-c",
            "-A",
            f"-S{script_path}",
            "-pmetapc",
            abs_dump_path
        ]
        
        # Pass Offset and Base via Environment Variable
        env = os.environ.copy()
        env["IDA_LIFT_OFFSET"] = str(offset)
        env["IDA_DUMP_BASE"] = str(base_addr)

        self.logger.info(f"Running IDA: {' '.join(cmd)}")
        
        try:
            # Run IDA
            # capture_output=True prevents IDA from hijacking the console buffer
            result = subprocess.run(cmd, check=True, timeout=60, env=env, capture_output=True, text=True) 
            
            # Read Output
            if os.path.exists(output_path):
                with open(output_path, "r") as f:
                    code = f.read()
                return code
            else:
                self.logger.error("IDA finished but output file missing.")
                return None
                
        except subprocess.TimeoutExpired:
             self.logger.error("IDA Timed out.")
             return None
        except Exception as e:
            self.logger.error(f"IDA Execution failed: {e}")
            return None

if __name__ == "__main__":
    # Test stub
    logging.basicConfig(level=logging.INFO)
    lifter = CodeLifter()
    # print(lifter.lift("test_dump.bin"))

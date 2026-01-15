
"""
Phase 4: LLM Analysis Agent
Component: Main Loop

Responsibility:
- Receive raw trap events from Middleware.
- Correlate with 'Table 1' Taxonomy.
- Invoke Strategy (LLM Prompting).
- Generate JSON Report.
"""

import json
import logging
from Agent.prompt_builder import PromptBuilder, CheatTaxonomy
from Agent.code_lifter import CodeLifter

class AnalysisAgent:
    def __init__(self):
        self.logger = logging.getLogger("LLM_Agent")
        self.taxonomy = CheatTaxonomy("Agent/taxonomy.json")
        self.prompter = PromptBuilder()
        self.lifter = CodeLifter()
        # Auto-detects Key or falls back to Mock
        self.llm = RealLLMService()

    def process_trap(self, trap_context):
        """
        Input: trap_context (Dict containing RIP, AccessType, Value, CallStack)
        Output: VulnerabilityReport (JSON)
        """
        self.logger.info(f"Processing Trap: RIP={trap_context.get('rip')}")
        
        # 1. Strategy Inference (Phase 4.1)
        strategy = self.taxonomy.infer_strategy(trap_context)
        self.logger.info(f"Inferred Strategy: {strategy}")
        
        # [Recursive Analysis State Machine]
        # Max Depth = 3 to prevent infinite loops
        max_attempts = 3
        current_lifted_code = ""

        # [Initialization] Calculate Base Address once
        base_addr = 0
        try:
            if 'dump_path' in trap_context:
                filename = os.path.basename(trap_context['dump_path'])
                parts = filename.split('_') 
                base_str = parts[2].split('.')[0]
                base_addr = int(base_str, 16)
        except:
            base_addr = 0

        # [Initial Lift] Lift the RIP
        try:
            rip_addr = int(trap_context['rip'], 16)
            offset = rip_addr - base_addr
            initial_code = self.lifter.lift(trap_context['dump_path'], offset, base_addr)
            if initial_code:
                current_lifted_code += f"\n// [Initial Context] RIP {hex(rip_addr)}\n" + initial_code
        except Exception as e:
            self.logger.error(f"Initial lift failed: {e}")

        # [Analysis Loop]
        for attempt in range(max_attempts):
            self.logger.info(f"--- Analysis Attempt {attempt + 1}/{max_attempts} ---")
            
            trap_context['lifted_code'] = current_lifted_code
            
            # 3. Prompt Construction
            prompt = self.prompter.build_prompt(trap_context, strategy)
            
            # 4. LLM Query
            response = self.llm.query(prompt, strategy)
            
            # 5. Protocol Handling
            status = response.get("status", "COMPLETE")
            
            if status == "NEED_MORE_INFO":
                target_func_str = response.get("target_function")
                reason = response.get("reason")
                self.logger.info(f"[Recursive] Agent requested more info: {target_func_str} ({reason})")
                
                try:
                    target_addr = int(target_func_str, 16)
                    target_offset = target_addr - base_addr
                    
                    new_code = self.lifter.lift(trap_context['dump_path'], target_offset, base_addr)
                    if new_code:
                        current_lifted_code += f"\n\n// [Recursive] Lifted {target_func_str}\n" + new_code
                        self.logger.info(f"[Recursive] Successfully appended code for {target_func_str}")
                        continue # Loop again
                    else:
                        self.logger.warning("[Recursive] Failed to lift target function.")
                        break # Give up
                except Exception as e:
                    self.logger.error(f"[Recursive] Error handling request: {e}")
                    break
            
            elif status == "COMPLETE":
                # Success
                final_report = response.get("report", {})
                return self.generate_report(final_report)
            
            else:
                # Fallback for old/mock format
                return self.generate_report(response)
        
        # If loop finishes without COMPLETE
        return self.generate_report({"error": "Analysis depth exceeded or incomplete."})

    def generate_report(self, llm_response):
        return json.dumps(llm_response, indent=2)

class RealLLMService:
    def __init__(self):
        # [Config] Hardcoded API Key for Prototype
        # Note: In production, use os.environ.get("OPENAI_API_KEY") for security.
        self.api_key = "your key"
        
        if not self.api_key:
            print("[!] Warning: OPENAI_API_KEY not set. Using Mock.")
            self.client = None
        else:
            try:
                from openai import OpenAI
                self.client = OpenAI(api_key=self.api_key)
                print("[+] OpenAI Client Initialized.")
            except ImportError:
                print("[!] Error: 'openai' module not found. Run pip install openai.")
                self.client = None

    def query(self, prompt, strategy):
        if not self.client:
            return MockLLMService().query(prompt, strategy)

        try:
            response = self.client.chat.completions.create(
                model="gpt-4", # Or gpt-3.5-turbo
                messages=[
                    {"role": "system", "content": "You are an expert Game Security Analyst. Analyze the provided C code and context to identify cheat logic. Output ONLY JSON."},
                    {"role": "user", "content": prompt}
                ],
                temperature=0.2
            )
            content = response.choices[0].message.content
            # Clean md fences if present
            if "```json" in content:
                content = content.split("```json")[1].split("```")[0]
            elif "```" in content:
                content = content.split("```")[1].split("```")[0]
            
            return json.loads(content)
        except Exception as e:
            print(f"[-] OpenAI API Error: {e}")
            return {"error": str(e)}

class MockLLMService:
    """
    Simulates LLM responses for demonstration purposes.
    (Paper Phase 4: LLM Analysis Agent - Simulation Stub)
    """
    def query(self, prompt, strategy):
        # Return different "Fake" insights based on strategies
        if strategy == "Entity Scan Analysis":
            return {
                "functionality": "ESP / Wallhack",
                "confidence": "High",
                "indicators": ["Reads EntityList Base", "Iterates Object Array", "Reads 3D Coordinates"],
                "risk": "Medium"
            }
        elif strategy == "Vector Math Verification":
            return {
                "functionality": "Aimbot",
                "confidence": "Critical",
                "indicators": ["Writes to ViewAngles", "Calculates Atan2", "Reads Enemy Head Position"],
                "risk": "High"
            }
        elif strategy == "Patch Analysis":
            return {
                "functionality": "Inline Hook / Code Patch",
                "confidence": "High",
                "indicators": ["Writes to .text section", "JMP Instruction Inserted"],
                "risk": "Critical"
            }
        else:
            return {
                "functionality": "Unknown Memory Access",
                "confidence": "Low",
                "indicators": ["Standard Read"],
                "risk": "Low"
            }




if __name__ == "__main__":
    import time
    import json
    import os

    import logging
    import traceback
    logging.basicConfig(level=logging.INFO)

    agent = AnalysisAgent()
    json_path = "c:\\Users\\Username\\Desktop\\VT_Plugin\\VT_Plugin\\agent_input.json"
    
    print(f"[*] Agent started. Watching: {json_path}")
    
    processed_lines = 0
    
    while True:
        if os.path.exists(json_path):
            with open(json_path, "r") as f:
                lines = f.readlines()
                
            if len(lines) > processed_lines:
                new_logs = lines[processed_lines:]
                for log in new_logs:
                    try:
                        if not log.strip():
                            continue
                        trap_data = json.loads(log.strip())
                        print(f"\n[!] New Trap Detected: {trap_data.get('description', 'Unknown')}")
                        report = agent.process_trap(trap_data)
                        print("[+] Analysis Report:")
                        print(json.dumps(report, indent=2))
                    except Exception as e:
                        print(f"[-] Error processing trap:")
                        traceback.print_exc()
                
                processed_lines = len(lines)
        
        time.sleep(1)

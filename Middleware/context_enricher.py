
import json
import logging
import os

class ContextEnricher:
    """
    Implements 'Context-Aware State Extraction' (Paper Phase 3).
    Augments raw addresses with human-readable semantic tags from configuration.
    """
    
    def __init__(self, config_path="semantics.json"):
        self.semantics = {}
        self.load_config(config_path)

    def load_config(self, path):
        """Loads address-to-tag mapping from JSON."""
        if not os.path.exists(path):
            logging.warning(f"Semantics config not found at {path}. Creating default Template.")
            self._create_template(path)
            return

        try:
            with open(path, 'r') as f:
                data = json.load(f)
                # Flatten or process as needed. Assuming simple Key-Value for now.
                # Format: {"0x1400B30C0": "ViewYaw", "0x1400B30C4": "ViewPitch"}
                self.semantics = {k.lower(): v for k, v in data.items()}
            logging.info(f"Loaded {len(self.semantics)} semantic tags.")
        except Exception as e:
            logging.error(f"Failed to load semantics: {e}")

    def _create_template(self, path):
        template = {
            "0x1400B30C0": "LocalPlayer.ViewAngles.Yaw",
            "0x1400B30C4": "LocalPlayer.ViewAngles.Pitch",
            "0x1400A1000": "EntityList.Head",
            "0x7FF7123456": "GWorld"
        }
        with open(path, 'w') as f:
            json.dump(template, f, indent=4)

    def enrich_event(self, event_data):
        """
        Augments a single event dictionary with semantic tags.
        """
        target = event_data.get("target") # "0x..." string
        if not target:
            return event_data
            
        # Normalize and Lookup
        target_norm = target.lower()
        if target_norm in self.semantics:
            tag = self.semantics[target_norm]
            logging.info(f"Enriching Address {target} -> {tag}")
            event_data["accessed_game_data_semantic"] = tag
            # Optionally update 'description' too if empty
            if not event_data.get("description"):
                event_data["description"] = f"Access to {tag}"
        else:
            event_data["accessed_game_data_semantic"] = "Unknown Dynamic Address"
            
        return event_data

if __name__ == "__main__":
    # Test Stub
    enricher = ContextEnricher()
    sample_event = {"target": "0x1400B30C0", "access_type": "READ"}
    print(enricher.enrich_event(sample_event))

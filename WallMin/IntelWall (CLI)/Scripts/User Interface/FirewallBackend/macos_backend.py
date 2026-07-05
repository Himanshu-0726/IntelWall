import platform
import shutil
import os
import tempfile
from FirewallBackend.base import FirewallBackend


class MacosBackend(FirewallBackend):

    def get_name(self):
        return "macos"

    def is_available(self):
        return platform.system() == "Darwin" and shutil.which("pfctl") is not None

    def is_active(self):
        if not self.is_available():
            return False
        ok, out = self.run_command(["pfctl", "-s", "info"], require_root=False)
        return ok and "Status: Enabled" in out

    def build_chain_command(self, table, chain_name, hook, priority, policy):
        return None

    def build_add_rule_command(self, table, chain, rule_dict):
        rule_type = rule_dict.get("type", "basic")
        parts = []

        if rule_type == "basic":
            action = rule_dict.get("action", "allow").lower()
            direction = "in" if chain.lower() in ("input", "in") else "out"
            parts = ["pass", direction]
            if action == "block":
                parts = ["block", direction]

        elif rule_type == "ip":
            src = rule_dict.get("source", "any")
            dst = rule_dict.get("destination", "any")
            action = rule_dict.get("action", "allow").lower()
            direction = "in" if chain.lower() in ("input", "in") else "out"
            parts = ["pass", direction] if action == "allow" else ["block", direction]
            if src != "any":
                parts += ["from", src]
            if dst != "any":
                parts += ["to", dst]

        elif rule_type == "port":
            proto = rule_dict.get("protocol", "tcp").lower()
            dport = rule_dict.get("dport", "any")
            sport = rule_dict.get("sport", "any")
            action = rule_dict.get("action", "allow").lower()
            direction = "in" if chain.lower() in ("input", "in") else "out"
            parts = ["pass", direction] if action == "allow" else ["block", direction]
            parts += ["proto", proto]
            if dport != "any":
                parts += ["port", dport]
            if sport != "any":
                parts += ["sport", sport]

        elif rule_type == "logging":
            direction = "in" if chain.lower() in ("input", "in") else "out"
            parts = ["pass", direction, "log"]

        elif rule_type == "stateful":
            action = rule_dict.get("action", "allow").lower()
            parts = ["pass", "in"]
            if action == "block":
                parts = ["block", "in"]
            parts += ["keep state"]

        elif rule_type == "rate_limit":
            action = rule_dict.get("action", "allow").lower()
            parts = ["pass", "in"]
            if action == "block":
                parts = ["block", "in"]
            parts += ["keep state", "max-src-conn-rate 10/30"]

        elif rule_type == "advanced":
            raw = rule_dict.get("raw_rule", "")
            if raw:
                # Block dangerous commands
                forbidden = ['flush', 'delete', 'reset', 'scrub']
                raw_lower = raw.lower()
                for word in forbidden:
                    if word in raw_lower:
                        return parts
                return raw.split()
            return None

        return parts if parts else None

    def build_delete_chain_command(self, table, chain):
        return None

    def build_delete_rule_command(self, table, chain, rule_num):
        return None

    def build_list_command(self, table=None):
        return ["pfctl", "-sr"]

    def build_flush_command(self, table=None):
        return ["pfctl", "-F", "all"]

    def backup(self):
        ok, out = self.run_command(["pfctl", "-sr"], require_root=False)
        return out if ok else ""

    def restore(self, state):
        try:
            fd, config_path = tempfile.mkstemp(prefix="intelwall_pf_", suffix=".conf")
            with os.fdopen(fd, "w") as f:
                f.write(state)
            ok, out = self.run_command(["pfctl", "-f", config_path])
            try:
                os.remove(config_path)
            except OSError:
                pass
            return ok, out
        except Exception as e:
            return False, str(e)

    def set_policy(self, direction, action):
        action_lower = action.lower()
        if action_lower not in ("block", "allow"):
            return False, f"Invalid action: {action}"
        direction_lower = direction.lower()
        if direction_lower not in ("in", "out"):
            return False, f"Invalid direction: {direction}"
        ok, _ = self.run_command(["pfctl", "-e"])
        if not ok:
            return False, "Failed to enable pf"
        rule = f"{action_lower} {direction_lower} all"
        fd, config_path = tempfile.mkstemp(prefix="intelwall_pf_", suffix=".conf")
        try:
            with os.fdopen(fd, "w") as f:
                f.write(rule + "\n")
            return self.run_command(["pfctl", "-f", config_path])
        finally:
            try:
                os.remove(config_path)
            except OSError:
                pass

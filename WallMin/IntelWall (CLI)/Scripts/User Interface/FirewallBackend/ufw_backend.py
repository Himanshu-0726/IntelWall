import os
import tempfile
from FirewallBackend.base import FirewallBackend


class UfwBackend(FirewallBackend):

    def get_name(self):
        return "ufw"

    def is_available(self):
        import shutil
        return shutil.which("ufw") is not None

    def is_active(self):
        ok, out = self.run_command(["ufw", "status"], require_root=False)
        return ok and "Status: active" in out

    def build_chain_command(self, table, chain_name, hook, priority, policy):
        return None

    def build_add_rule_command(self, table, chain, rule_dict):
        rule_type = rule_dict.get("type", "basic")

        if rule_type == "basic":
            action = rule_dict.get("action", "allow").lower()
            return ["ufw", "default", action, "incoming"]

        elif rule_type == "ip":
            src = rule_dict.get("source", "any")
            dst = rule_dict.get("destination", "any")
            action = rule_dict.get("action", "allow").lower()
            if src != "any":
                return ["ufw", action, "from", src]
            if dst != "any":
                return ["ufw", action, "to", dst]
            return ["ufw", action, "from", "any"]

        elif rule_type == "port":
            proto = rule_dict.get("protocol", "tcp")
            dport = rule_dict.get("dport", "any")
            action = rule_dict.get("action", "allow").lower()
            if dport != "any":
                return ["ufw", action, dport, proto]
            return ["ufw", action, proto]

        elif rule_type == "logging":
            level = rule_dict.get("log_level", "low")
            return ["ufw", "logging", level]

        elif rule_type == "stateful":
            return None

        elif rule_type == "rate_limit":
            dport = rule_dict.get("dport", "22")
            return ["ufw", "limit", dport]

        elif rule_type == "advanced":
            raw = rule_dict.get("raw_rule", "")
            if raw:
                # Block dangerous commands
                forbidden = ['delete', 'flush', 'reset', 'disable', 'reset']
                raw_lower = raw.lower()
                for word in forbidden:
                    if word in raw_lower:
                        return None
                return ["ufw"] + raw.split()
            return None

        return None

    def build_delete_chain_command(self, table, chain):
        return None

    def build_delete_rule_command(self, table, chain, rule_num):
        return ["ufw", "delete", str(rule_num)]

    def build_list_command(self, table=None):
        return ["ufw", "status", "verbose", "numbered"]

    def build_flush_command(self, table=None):
        return ["ufw", "reset"]

    def backup(self):
        ok, out = self.run_command(["ufw", "show", "raw"], require_root=False)
        return out if ok else ""

    def restore(self, state):
        ok, out = self.run_command(["ufw", "disable"])
        if not ok:
            return False, out
        if state:
            try:
                fd, rules_file = tempfile.mkstemp(prefix="intelwall_ufw_", suffix=".rules")
                with os.fdopen(fd, "w") as f:
                    f.write(state)
                restore_ok, restore_out = self.run_command(["ufw", "import", rules_file])
                try:
                    os.remove(rules_file)
                except OSError:
                    pass
                if restore_ok:
                    return True, restore_out
            except Exception:
                pass
        try:
            import subprocess
            r = subprocess.run(
                ["ufw", "--force", "enable"],
                capture_output=True, text=True, timeout=30
            )
            return r.returncode == 0, r.stdout.strip() or r.stderr.strip()
        except Exception as e:
            return False, str(e)

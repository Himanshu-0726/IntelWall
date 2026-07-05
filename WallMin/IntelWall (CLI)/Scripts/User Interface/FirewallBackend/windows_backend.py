import platform
import os
import tempfile
from FirewallBackend.base import FirewallBackend


class WindowsBackend(FirewallBackend):

    def get_name(self):
        return "windows"

    def is_available(self):
        return platform.system() == "Windows"

    def is_active(self):
        if not self.is_available():
            return False
        ok, out = self.run_command(
            ["netsh", "advfirewall", "show", "allprofiles", "state"],
            require_root=False
        )
        return ok and "ON" in out.upper()

    def build_chain_command(self, table, chain_name, hook, priority, policy):
        return None

    def build_add_rule_command(self, table, chain, rule_dict):
        rule_type = rule_dict.get("type", "basic")
        parts = ["netsh", "advfirewall", "firewall", "add", "rule"]

        if rule_type == "basic":
            action = rule_dict.get("action", "allow").lower()
            direction = "in" if chain.lower() in ("input", "in") else "out"
            parts += [
                "name", f"IntelWall_{chain}_{action}",
                "dir", direction,
                "action", action,
                "enable", "yes"
            ]

        elif rule_type == "ip":
            src = rule_dict.get("source", "any")
            dst = rule_dict.get("destination", "any")
            action = rule_dict.get("action", "allow").lower()
            direction = "in" if chain.lower() in ("input", "in") else "out"
            parts += [
                "name", f"IntelWall_{chain}_{action}_{src}",
                "dir", direction,
                "action", action,
                "enable", "yes"
            ]
            if src != "any":
                parts += ["remoteip", src]
            if dst != "any":
                parts += ["localip", dst]

        elif rule_type == "port":
            proto = rule_dict.get("protocol", "tcp").lower()
            dport = rule_dict.get("dport", "any")
            sport = rule_dict.get("sport", "any")
            action = rule_dict.get("action", "allow").lower()
            direction = "in" if chain.lower() in ("input", "in") else "out"
            parts += [
                "name", f"IntelWall_{chain}_{proto}_{dport}",
                "dir", direction,
                "protocol", proto,
                "action", action,
                "enable", "yes"
            ]
            if dport != "any":
                parts += ["remoteport", dport]
            if sport != "any":
                parts += ["localport", sport]

        elif rule_type == "logging":
            level = rule_dict.get("log_level", "low").lower()
            parts += [
                "name", f"IntelWall_{chain}_logging",
                "dir", "in",
                "action", "allow",
                "enable", "yes",
                "logging", level
            ]

        elif rule_type == "stateful":
            action = rule_dict.get("action", "allow").lower()
            parts += [
                "name", f"IntelWall_{chain}_stateful",
                "dir", "in",
                "action", action,
                "enable", "yes"
            ]

        elif rule_type == "rate_limit":
            action = rule_dict.get("action", "allow").lower()
            parts += [
                "name", f"IntelWall_{chain}_ratelimit",
                "dir", "in",
                "action", action,
                "enable", "yes"
            ]

        elif rule_type == "advanced":
            raw = rule_dict.get("raw_rule", "")
            if raw:
                # Block dangerous commands that could destroy existing rules
                forbidden = ['delete', 'flush', 'reset', 'remove', 'disable']
                raw_lower = raw.lower()
                for word in forbidden:
                    if word in raw_lower:
                        return None
                parts += raw.split()
                return parts
            return None

        return parts

    def build_delete_chain_command(self, table, chain):
        return [
            "netsh", "advfirewall", "firewall", "delete", "rule",
            "name", f"IntelWall_{chain}",
            "dir", "in"
        ]

    def build_delete_rule_command(self, table, chain, rule_name):
        return [
            "netsh", "advfirewall", "firewall", "delete", "rule",
            "name", str(rule_name)
        ]

    def build_list_command(self, table=None):
        return ["netsh", "advfirewall", "firewall", "show", "rule", "name", "all"]

    def build_flush_command(self, table=None):
        return [
            "netsh", "advfirewall", "firewall", "delete", "rule",
            "name", "all", "dir", "in", "remoteip=any"
        ]

    def backup(self):
        backup_path = os.path.join(tempfile.gettempdir(), "intelwall_backup.wfw")
        ok, out = self.run_command(
            ["netsh", "advfirewall", "export", backup_path],
            require_root=False
        )
        if ok:
            try:
                with open(backup_path, "r", encoding="utf-16", errors="ignore") as f:
                    return f.read()
            except Exception:
                return backup_path
        return ""

    def restore(self, state):
        backup_path = os.path.join(tempfile.gettempdir(), "intelwall_backup.wfw")
        if state and os.path.exists(state):
            backup_path = state
        ok, out = self.run_command(
            ["netsh", "advfirewall", "import", backup_path],
            require_root=False
        )
        return ok, out

    def set_policy(self, direction, action):
        cmd = [
            "netsh", "advfirewall", "set", "allprofiles",
            f"{direction}policy", action.lower()
        ]
        return self.run_command(cmd)

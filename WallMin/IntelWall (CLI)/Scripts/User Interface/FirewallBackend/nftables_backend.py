from FirewallBackend.base import FirewallBackend


class NftablesBackend(FirewallBackend):

    def get_name(self):
        return "nftables"

    def is_available(self):
        import shutil
        return shutil.which("nft") is not None

    def is_active(self):
        ok, out = self.run_command(["nft", "list", "ruleset"], require_root=False)
        return ok and bool(out.strip())

    def build_chain_command(self, table, chain_name, hook, priority, policy):
        hook_map = {"input": "input", "output": "output", "forward": "forward"}
        h = hook_map.get(hook.lower(), hook.lower())
        return [
            "nft", "add", "chain", "ip", table, chain_name,
            "{", "type", "filter", "hook", h, "priority", str(priority),
            ";", "policy", policy.lower(), ";", "}"
        ]

    def build_add_rule_command(self, table, chain, rule_dict):
        rule_type = rule_dict.get("type", "basic")
        parts = ["nft", "add", "rule", "ip", table, chain]

        if rule_type == "basic":
            parts.append(rule_dict.get("action", "accept").lower())

        elif rule_type == "ip":
            src = rule_dict.get("source", "any")
            dst = rule_dict.get("destination", "any")
            if src != "any":
                parts += ["ip", "saddr", src]
            if dst != "any":
                parts += ["ip", "daddr", dst]
            parts.append(rule_dict.get("action", "accept").lower())

        elif rule_type == "port":
            proto = rule_dict.get("protocol", "tcp")
            dport = rule_dict.get("dport", "any")
            sport = rule_dict.get("sport", "any")
            if dport != "any":
                parts += [proto, "dport", dport]
            if sport != "any":
                parts += [proto, "sport", sport]
            parts.append(rule_dict.get("action", "accept").lower())

        elif rule_type == "logging":
            prefix = rule_dict.get("log_prefix", "LOG: ")
            level = rule_dict.get("log_level", "info")
            parts += ["log", "prefix", f'"{prefix}"', "level", level]

        elif rule_type == "stateful":
            state = rule_dict.get("state", "established,related")
            action = rule_dict.get("action", "accept").lower()
            parts += ["ct", "state", state, action]

        elif rule_type == "rate_limit":
            limit = rule_dict.get("limit", "10/second")
            burst = rule_dict.get("burst", "20")
            action = rule_dict.get("action", "accept").lower()
            parts += ["limit", "rate", limit, "burst", burst, action]

        elif rule_type == "advanced":
            raw = rule_dict.get("raw_rule", "accept")
            # Block dangerous commands
            forbidden = ['delete', 'flush', 'reset', 'remove', 'table']
            raw_lower = raw.lower()
            for word in forbidden:
                if word in raw_lower:
                    return parts
            parts += raw.split()

        return parts

    def build_delete_chain_command(self, table, chain):
        return ["nft", "delete", "chain", "ip", table, chain]

    def build_delete_rule_command(self, table, chain, handle):
        return ["nft", "delete", "rule", "ip", table, chain, "handle", str(handle)]

    def build_list_command(self, table=None):
        if table:
            return ["nft", "list", "table", "ip", table]
        return ["nft", "list", "ruleset"]

    def build_flush_command(self, table=None):
        if table:
            return ["nft", "flush", "table", "ip", table]
        return ["nft", "flush", "ruleset"]

    def backup(self):
        ok, out = self.run_command(["nft", "list", "ruleset"], require_root=False)
        return out if ok else ""

    def restore(self, state):
        ok, out = self.run_command(["nft", "flush", "ruleset"])
        if not ok:
            return False, out
        cmd = ["nft", "-f", "-"]
        try:
            import subprocess
            r = subprocess.run(cmd, input=state, capture_output=True, text=True, timeout=30)
            return r.returncode == 0, r.stdout.strip() or r.stderr.strip()
        except Exception as e:
            return False, str(e)

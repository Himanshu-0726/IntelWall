from FirewallBackend.base import FirewallBackend


class IptablesBackend(FirewallBackend):

    def get_name(self):
        return "iptables"

    def is_available(self):
        import shutil
        return shutil.which("iptables") is not None

    def is_active(self):
        ok, out = self.run_command(["iptables", "-L", "-n"], require_root=False)
        return ok and len(out.strip().splitlines()) > 8

    def build_chain_command(self, table, chain_name, hook, priority, policy):
        chain_map = {"input": "INPUT", "output": "OUTPUT", "forward": "FORWARD"}
        c = chain_map.get(hook.lower(), chain_name.upper())
        return ["iptables", "-t", table, "-N", c]

    def build_add_rule_command(self, table, chain, rule_dict):
        chain_map = {"input": "INPUT", "output": "OUTPUT", "forward": "FORWARD"}
        c = chain_map.get(chain.lower(), chain.upper())
        rule_type = rule_dict.get("type", "basic")
        parts = ["iptables", "-t", table, "-A", c]

        if rule_type == "basic":
            action = rule_dict.get("action", "ACCEPT").upper()
            parts += ["-j", action]

        elif rule_type == "ip":
            src = rule_dict.get("source", "any")
            dst = rule_dict.get("destination", "any")
            if src != "any":
                parts += ["-s", src]
            if dst != "any":
                parts += ["-d", dst]
            parts += ["-j", rule_dict.get("action", "ACCEPT").upper()]

        elif rule_type == "port":
            proto = rule_dict.get("protocol", "tcp")
            dport = rule_dict.get("dport", "any")
            sport = rule_dict.get("sport", "any")
            parts += ["-p", proto]
            if dport != "any":
                parts += ["--dport", dport]
            if sport != "any":
                parts += ["--sport", sport]
            parts += ["-j", rule_dict.get("action", "ACCEPT").upper()]

        elif rule_type == "logging":
            prefix = rule_dict.get("log_prefix", "LOG: ")
            level = rule_dict.get("log_level", "info")
            parts += ["-j", "LOG", "--log-prefix", f'"{prefix}"', "--log-level", level]

        elif rule_type == "stateful":
            state = rule_dict.get("state", "ESTABLISHED,RELATED")
            action = rule_dict.get("action", "ACCEPT").upper()
            parts += ["-m", "state", "--state", state.upper(), "-j", action]

        elif rule_type == "rate_limit":
            limit = rule_dict.get("limit", "10")
            if "/" not in limit:
                limit = f"{limit}/sec"
            burst = rule_dict.get("burst", "20")
            action = rule_dict.get("action", "ACCEPT").upper()
            parts += ["-m", "limit", "--limit", limit, "--limit-burst", burst, "-j", action]

        elif rule_type == "advanced":
            raw = rule_dict.get("raw_rule", "-j ACCEPT")
            # Block dangerous commands
            forbidden = ['-F', '-X', '-P', '--flush', '--delete', '--policy']
            raw_lower = raw.lower()
            for word in forbidden:
                if word.lower() in raw_lower:
                    return parts
            parts += raw.split()

        return parts

    def build_delete_chain_command(self, table, chain):
        chain_map = {"input": "INPUT", "output": "OUTPUT", "forward": "FORWARD"}
        c = chain_map.get(chain.lower(), chain.upper())
        return ["iptables", "-t", table, "-X", c]

    def build_delete_rule_command(self, table, chain, rule_num):
        chain_map = {"input": "INPUT", "output": "OUTPUT", "forward": "FORWARD"}
        c = chain_map.get(chain.lower(), chain.upper())
        return ["iptables", "-t", table, "-D", c, str(rule_num)]

    def build_list_command(self, table=None):
        if table:
            return ["iptables", "-t", table, "-L", "-n", "-v", "--line-numbers"]
        return ["iptables", "-L", "-n", "-v", "--line-numbers"]

    def build_flush_command(self, table=None):
        if table:
            return ["iptables", "-t", table, "-F"]
        return ["iptables", "-F"]

    def backup(self):
        ok, out = self.run_command(["iptables-save"], require_root=False)
        return out if ok else ""

    def restore(self, state):
        try:
            import subprocess
            r = subprocess.run(
                ["iptables-restore"],
                input=state,
                capture_output=True,
                text=True,
                timeout=30
            )
            if r.returncode != 0:
                r = subprocess.run(
                    ["sudo", "iptables-restore"],
                    input=state,
                    capture_output=True,
                    text=True,
                    timeout=30
                )
            return r.returncode == 0, r.stdout.strip() or r.stderr.strip()
        except Exception as e:
            return False, str(e)

from ui_components import display_panel, get_input


class Add:
    def __init__(self, chains):
        self.chains = chains
        self.last_chain_name = None
        self.last_rule = None

    def add_chain(self, table_name=None):
        display_panel("Add Chain", "[cyan]Please provide the details for the new chain.[/cyan]", "cyan")
        chain_name = get_input("[yellow]Enter the name of the chain: [/yellow]")
        hook = get_input("[yellow]Enter the hook (e.g., 'input', 'output', 'forward'): [/yellow]")
        priority = get_input("[yellow]Enter the priority (e.g., '0', '-1'): [/yellow]")
        policy = get_input("[yellow]Enter the policy (e.g., 'accept', 'drop'): [/yellow]")

        if chain_name in self.chains:
            return f"[red]Chain '{chain_name}' already exists.[/red]"

        self.chains[chain_name] = {
            "table": table_name,
            "hook": hook,
            "priority": priority,
            "policy": policy,
            "rules": []
        }
        self.last_chain_name = chain_name
        return f"[green]Chain '{chain_name}' added successfully.[/green]"

    def add_rule(self):
        display_panel("Add Rule", "[cyan]Please provide the details for the new rule.[/cyan]", "cyan")
        chain_name = get_input("[yellow]Enter the chain name to add the rule to: [/yellow]")
        if chain_name not in self.chains:
            return f"[red]Chain '{chain_name}' does not exist. Please add the chain first.[/red]"

        display_panel(
            "Rule Types",
            "[cyan]Select the type of rule you want to add:[/cyan]\n"
            "[yellow]1. Basic Rules\n2. IP-Based Rules\n3. Port-Based Rules\n"
            "4. Logging and Monitoring Rules\n5. Stateful Rules\n6. Rate Limiting Rules\n7. Advanced Rules[/yellow]",
            "cyan"
        )
        rule_type = get_input("[yellow]Enter the number corresponding to the rule type: [/yellow]")

        result = None
        if rule_type == "1":
            result = self._add_basic_rule(chain_name)
        elif rule_type == "2":
            result = self._add_ip_based_rule(chain_name)
        elif rule_type == "3":
            result = self._add_port_based_rule(chain_name)
        elif rule_type == "4":
            result = self._add_logging_rule(chain_name)
        elif rule_type == "5":
            result = self._add_stateful_rule(chain_name)
        elif rule_type == "6":
            result = self._add_rate_limiting_rule(chain_name)
        elif rule_type == "7":
            result = self._add_advanced_rule(chain_name)
        else:
            return "[red]Invalid rule type selected. Please try again.[/red]"

        self.last_chain_name = chain_name
        if self.chains[chain_name]["rules"]:
            self.last_rule = self.chains[chain_name]["rules"][-1]
        return result

    def _add_basic_rule(self, chain_name):
        action = get_input("[yellow]Enter the action (e.g., 'accept', 'drop', 'reject'): [/yellow]")
        rule = {"type": "basic", "action": action}
        self.chains[chain_name]["rules"].append(rule)
        return f"[green]Basic rule added to chain '{chain_name}'.[/green]"

    def _add_ip_based_rule(self, chain_name):
        source = get_input("[yellow]Enter the source IP address (e.g., '192.168.1.1/24', 'any'): [/yellow]")
        destination = get_input("[yellow]Enter the destination IP address (e.g., '192.168.1.2/24', 'any'): [/yellow]")
        action = get_input("[yellow]Enter the action (e.g., 'accept', 'drop', 'reject'): [/yellow]")
        rule = {"type": "ip", "source": source, "destination": destination, "action": action}
        self.chains[chain_name]["rules"].append(rule)
        return f"[green]IP-based rule added to chain '{chain_name}'.[/green]"

    def _add_port_based_rule(self, chain_name):
        protocol = get_input("[yellow]Enter the protocol (e.g., 'tcp', 'udp'): [/yellow]")
        sport = get_input("[yellow]Enter the source port (e.g., '80', 'any'): [/yellow]")
        dport = get_input("[yellow]Enter the destination port (e.g., '443', 'any'): [/yellow]")
        action = get_input("[yellow]Enter the action (e.g., 'accept', 'drop', 'reject'): [/yellow]")
        rule = {"type": "port", "protocol": protocol, "sport": sport, "dport": dport, "action": action}
        self.chains[chain_name]["rules"].append(rule)
        return f"[green]Port-based rule added to chain '{chain_name}'.[/green]"

    def _add_logging_rule(self, chain_name):
        log_prefix = get_input("[yellow]Enter the log prefix (e.g., 'LOGGING: '): [/yellow]")
        log_level = get_input("[yellow]Enter the log level (e.g., 'info', 'warning'): [/yellow]")
        rule = {"type": "logging", "log_prefix": log_prefix, "log_level": log_level}
        self.chains[chain_name]["rules"].append(rule)
        return f"[green]Logging rule added to chain '{chain_name}'.[/green]"

    def _add_stateful_rule(self, chain_name):
        state = get_input("[yellow]Enter the connection state (e.g., 'new', 'established'): [/yellow]")
        action = get_input("[yellow]Enter the action (e.g., 'accept', 'drop'): [/yellow]")
        rule = {"type": "stateful", "state": state, "action": action}
        self.chains[chain_name]["rules"].append(rule)
        return f"[green]Stateful rule added to chain '{chain_name}'.[/green]"

    def _add_rate_limiting_rule(self, chain_name):
        limit = get_input("[yellow]Enter the rate limit (e.g., '10/sec', '5/min'): [/yellow]")
        burst = get_input("[yellow]Enter the burst limit (e.g., '20', '10'): [/yellow]")
        action = get_input("[yellow]Enter the action (e.g., 'accept', 'drop'): [/yellow]")
        rule = {"type": "rate_limit", "limit": limit, "burst": burst, "action": action}
        self.chains[chain_name]["rules"].append(rule)
        return f"[green]Rate-limiting rule added to chain '{chain_name}'.[/green]"

    def _add_advanced_rule(self, chain_name):
        raw_rule = get_input("[yellow]Enter the advanced rule details (e.g., 'meta l4proto tcp accept'): [/yellow]")
        rule = {"type": "advanced", "raw_rule": raw_rule}
        self.chains[chain_name]["rules"].append(rule)
        return f"[green]Advanced rule added to chain '{chain_name}'.[/green]"

    def display_chains_and_rules(self):
        if not self.chains:
            return "[red]No chains or rules found.[/red]"

        output = []
        for chain_name, chain_data in self.chains.items():
            output.append(f"\n[cyan]Chain: {chain_name}[/cyan]")
            output.append(f"  Table: {chain_data['table']}")
            output.append(f"  Hook: {chain_data['hook']}")
            output.append(f"  Priority: {chain_data['priority']}")
            output.append(f"  Policy: {chain_data['policy']}")
            output.append("  Rules:")
            for rule in chain_data["rules"]:
                output.append(f"    - {rule}")
        return "\n".join(output)

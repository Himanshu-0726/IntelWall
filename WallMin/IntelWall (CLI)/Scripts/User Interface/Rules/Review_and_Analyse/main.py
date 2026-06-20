from ui_components import display_panel, get_input


class ReviewAndAnalyse:
    def __init__(self, chains):
        self.chains = chains

    def review_chains_and_rules(self):
        if not self.chains:
            return "[bold red]No chains or rules found.[/bold red]"

        output = []
        for chain_name, chain_data in self.chains.items():
            output.append(f"\n[bold cyan]Chain: {chain_name}[/bold cyan]")
            output.append(f"  Table: {chain_data['table']}")
            output.append(f"  Hook: {chain_data['hook']}")
            output.append(f"  Priority: {chain_data['priority']}")
            output.append(f"  Policy: {chain_data['policy']}")
            output.append("  Rules:")
            for i, rule in enumerate(chain_data["rules"], 1):
                output.append(f"    {i}. {rule}")
        return "\n".join(output)

    def analyse_chains_and_rules(self):
        if not self.chains:
            return "[bold red]No chains or rules found to analyze.[/bold red]"

        output = []
        issues = 0
        warnings = 0

        for chain_name, chain_data in self.chains.items():
            output.append(f"\n[bold cyan]Analyzing Chain: {chain_name}[/bold cyan]")

            if chain_data["policy"] == "accept" and not chain_data["rules"]:
                output.append(f"[bold red]  [!] Issue: Chain '{chain_name}' has 'accept' policy but no rules. All traffic passes through![/bold red]")
                issues += 1

            if chain_data["policy"] == "drop" and not chain_data["rules"]:
                output.append(f"[bold yellow]  [~] Warning: Chain '{chain_name}' drops all traffic (no rules defined).[/bold yellow]")
                warnings += 1

            for rule in chain_data["rules"]:
                rule_type = rule.get("type", "")

                if rule_type == "ip" and rule.get("source") == "any" and rule.get("destination") == "any":
                    output.append(f"[bold yellow]  [~] Warning: Rule {rule} allows/restricts ALL traffic. Consider restricting.[/bold yellow]")
                    warnings += 1

                if rule_type == "port" and rule.get("dport") == "22":
                    output.append(f"[bold yellow]  [~] Info: SSH (port 22) rule detected. Ensure it is secured.[/bold yellow]")
                    warnings += 1

                if rule_type == "basic" and rule.get("action") in ("accept", "ACCEPT"):
                    output.append(f"[bold yellow]  [~] Warning: Accept-all rule found in chain '{chain_name}'.[/bold yellow]")
                    warnings += 1

                if rule_type == "port" and rule.get("dport") in ("80", "443"):
                    output.append(f"[bold cyan]  [i] Info: Web traffic rule (port {rule.get('dport')}) detected.[/bold cyan]")

        output.append(f"\n[bold cyan]Summary: {issues} issue(s), {warnings} warning(s)[/bold cyan]")
        return "\n".join(output)

    def get_live_status(self, backend, table=None):
        cmd = backend.build_list_command(table)
        success, output = backend.execute(cmd)
        if success and output:
            return f"[bold cyan]Live Firewall Status ({backend.get_name()}):[/bold cyan]\n\n{output}"
        return f"[bold red]Could not retrieve live status from {backend.get_name()}.[/bold red]"

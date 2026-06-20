from ui_components import display_panel, get_input


class Delete:
    def __init__(self, chains):
        self.chains = chains
        self.last_deleted_chain = None
        self.last_deleted_index = None

    def delete_chain(self):
        display_panel("Delete Chain", "Enter the details of the chain to delete.", "cyan")
        chain_name = get_input("Enter the name of the chain to delete: ")
        if chain_name in self.chains:
            del self.chains[chain_name]
            self.last_deleted_chain = chain_name
            return f"[bold green]Chain '{chain_name}' deleted successfully.[/bold green]"
        else:
            return f"[bold red]Chain '{chain_name}' does not exist.[/bold red]"

    def delete_rule(self):
        display_panel("Delete Rule", "Enter the details of the rule to delete.", "cyan")
        chain_name = get_input("Enter the chain name to delete the rule from: ")
        if chain_name not in self.chains:
            return f"[bold red]Chain '{chain_name}' does not exist.[/bold red]"

        if not self.chains[chain_name]["rules"]:
            return f"[bold red]No rules found in chain '{chain_name}'.[/bold red]"

        display_panel(
            "Rules in Chain",
            "Select the rule to delete:\n" +
            "\n".join(f"[bold yellow]{i + 1}. {rule}[/bold yellow]" for i, rule in enumerate(self.chains[chain_name]["rules"])),
            "cyan"
        )
        rule_index = get_input("Enter the number corresponding to the rule to delete: ")
        if rule_index.isdigit() and 1 <= int(rule_index) <= len(self.chains[chain_name]["rules"]):
            idx = int(rule_index) - 1
            rule = self.chains[chain_name]["rules"].pop(idx)
            self.last_deleted_chain = chain_name
            self.last_deleted_index = rule_index
            return f"[bold green]Rule '{rule}' deleted successfully from chain '{chain_name}'.[/bold green]"
        else:
            return "[bold red]Invalid rule selection. Please try again.[/bold red]"

    def display_chains_and_rules(self):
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

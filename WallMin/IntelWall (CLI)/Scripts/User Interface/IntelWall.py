#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import sys
import json
import hashlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from ui_components import display_panel, get_input
from Rules.Add.main import Add
from Rules.Modify.main import Modify
from Rules.Delete.main import Delete
from Rules.Review_and_Analyse.main import ReviewAndAnalyse
from FirewallBackend import get_backend
from FirewallBackend.detector import detect_available, detect_active, is_root
from Presets.templates import TEMPLATES
from Presets.manager import (
    save_preset, load_preset, list_presets,
    delete_preset, apply_preset
)

NFTABLES_TABLES = ["filter", "nat", "mangle", "raw", "security"]


class User:
    def __init__(self, username):
        self.username = username
        self.user_id = hashlib.sha256(username.encode()).hexdigest()[:16]
        self.filepath = f"{self.user_id}.json"
        self.data = self.load_user_data()

    def load_user_data(self):
        if os.path.exists(self.filepath):
            with open(self.filepath, 'r') as file:
                return json.load(file)
        else:
            return {"username": self.username, "chains": {}}

    def save_user_data(self):
        with open(self.filepath, 'w') as file:
            json.dump(self.data, file, indent=4)


def authenticate_user():
    display_panel(
        "Authentication",
        "[bold cyan]Welcome to IntelWall![/bold cyan]\n\nEnter your username to proceed:",
        "cyan"
    )
    username = get_input("[bold yellow]Username: [/bold yellow]")
    return User(username)


def check_root():
    import platform
    if platform.system() == "Windows":
        return True
    if not is_root():
        display_panel(
            "Root Required",
            "[bold red]IntelWall requires root privileges to manage firewall rules.\n"
            "Please run with: sudo python3 IntelWall.py[/bold red]",
            "red"
        )
        resp = get_input("[bold yellow]Continue in demo mode (no real execution)? [y/n]: [/bold yellow]")
        return resp.lower() == 'y'
    return True


def choose_backend():
    available = detect_available()
    active = detect_active()

    if not available:
        display_panel(
            "No Firewall Found",
            "[bold red]No supported firewall (nftables/iptables/UFW) detected on this system.\n"
            "IntelWall will run in demo mode.[/bold red]",
            "red"
        )
        return None, False

    options = []
    for b in available:
        label = b
        if b == active:
            label += " [bold green](active)[/bold green]"
        options.append(label)

    display_panel(
        "Choose Firewall Backend",
        "[bold cyan]Select the firewall backend to manage:[/bold cyan]\n" +
        "\n".join(f"[bold yellow]{i+1}. {opt}[/bold yellow]" for i, opt in enumerate(options)) +
        "\n[bold yellow]0. Back[/bold yellow]",
        "cyan",
        level="1.1"
    )

    while True:
        choice = get_input("[bold yellow]Enter choice: [/bold yellow]")
        if choice == "0":
            return None, False
        if choice.isdigit() and 1 <= int(choice) <= len(available):
            return get_backend(available[int(choice) - 1]), True
        display_panel("Invalid", "[bold red]Please select a valid option.[/bold red]", "red")


def choose_table():
    display_panel(
        "Choose Table",
        "[bold cyan]Select a table to work with:[/bold cyan]\n" +
        "\n".join(f"[bold yellow]{i + 1}. {table}[/bold yellow]" for i, table in enumerate(NFTABLES_TABLES)) +
        "\n[bold yellow]0. Back[/bold yellow]",
        "cyan",
        level="1.2"
    )
    while True:
        choice = get_input("[bold yellow]Enter choice: [/bold yellow]")
        if choice == "0":
            return None
        if choice.isdigit() and 1 <= int(choice) <= len(NFTABLES_TABLES):
            return NFTABLES_TABLES[int(choice) - 1]
        display_panel("Invalid", "[bold red]Please select a valid table.[/bold red]", "red")


def confirm_commands(commands, backend_name):
    display_panel(
        "Commands to Execute",
        f"[bold cyan]Backend: {backend_name}[/bold cyan]\n\n" +
        "\n".join(f"[bold yellow]$ {' '.join(cmd)}[/bold yellow]" if isinstance(cmd, list) else f"[bold yellow]$ {cmd}[/bold yellow]" for cmd in commands),
        "cyan"
    )
    choice = get_input("[bold yellow]Execute these commands? [y/n]: [/bold yellow]")
    return choice.lower() == 'y'


def apply_template(template_key, backend, user):
    template = TEMPLATES[template_key]
    backend_name = backend.get_name() if backend else "demo"
    rules = template["rules"].get(backend_name, template["rules"].get("nftables", []))

    display_panel(
        f"Applying: {template['name']}",
        f"[bold cyan]{template['icon']} {template['name']}[/bold cyan]\n\n"
        f"{template['description']}\n\n"
        f"[bold yellow]This will apply {len(rules)} rule(s).[/bold yellow]",
        "cyan"
    )

    choice = get_input("[bold yellow]Proceed? [y/n]: [/bold yellow]")
    if choice.lower() != 'y':
        display_panel("Cancelled", "[bold yellow]Template application cancelled.[/bold yellow]", "yellow")
        return

    if backend:
        snapshot = backend.backup()
        if snapshot:
            preset_name = f"{template_key}-{__import__('datetime').datetime.now().strftime('%Y%m%d-%H%M%S')}"
            save_preset(preset_name, backend_name, snapshot, user.data.get("chains"))
            display_panel("Snapshot Saved", f"[bold green]Previous state saved as preset: {preset_name}[/bold green]", "green")

        commands = []
        for rule in rules:
            cmd = backend.build_add_rule_command("filter", "input", rule)
            if cmd:
                commands.append(cmd)

        if not commands:
            display_panel("No Commands", "[bold yellow]No commands to execute for this template.[/bold yellow]", "yellow")
            return

        if not confirm_commands(commands, backend_name):
            display_panel("Cancelled", "[bold yellow]Execution cancelled.[/bold yellow]", "yellow")
            return

        results = []
        for cmd in commands:
            success, output = backend.execute(cmd)
            status = "[bold green]OK[/bold green]" if success else "[bold red]FAIL[/bold red]"
            results.append(f"{status}  {' '.join(cmd)}")
            if output:
                results.append(f"       {output}")

        display_panel(
            "Execution Results",
            "\n".join(results),
            "green" if all("[bold green]" in r for r in results) else "yellow"
        )
    else:
        for rule in rules:
            chain_name = "input"
            if chain_name not in user.data["chains"]:
                user.data["chains"][chain_name] = {
                    "table": "filter", "hook": "input",
                    "priority": "0", "policy": template.get("default_policy", "accept"),
                    "rules": []
                }
            user.data["chains"][chain_name]["rules"].append(rule)
        user.save_user_data()
        display_panel(
            "Demo Mode",
            f"[bold green]{len(rules)} rule(s) saved to JSON (no real execution on Windows).[/bold green]\n\n"
            "[bold yellow]On Linux with a firewall backend, these rules would be applied live.[/bold yellow]",
            "green"
        )


def manage_demo_rules(user):
    add = Add(user.data["chains"])
    delete = Delete(user.data["chains"])
    modify = Modify(user.data["chains"])
    review = ReviewAndAnalyse(user.data["chains"])

    while True:
        display_panel(
            "Manage Rules (Demo Mode)",
            "[bold cyan]Rules are saved to JSON only (no real firewall execution).[/bold cyan]\n\n"
            "[bold yellow]1. Add Chain\n2. Add Rule\n3. Delete Chain\n"
            "4. Delete Rule\n5. Modify Chain\n6. Modify Rule\n"
            "7. Review Rules\n8. Analyze Rules\n0. Back[/bold yellow]",
            "cyan",
            level="2"
        )
        choice = get_input("[bold yellow]Enter choice: [/bold yellow]")

        if choice == "0":
            break
        elif choice == "1":
            output = add.add_chain()
            display_panel("Result", output, "green")
        elif choice == "2":
            output = add.add_rule()
            display_panel("Result", output, "green")
        elif choice == "3":
            output = delete.delete_chain()
            display_panel("Result", output, "green")
        elif choice == "4":
            output = delete.delete_rule()
            display_panel("Result", output, "green")
        elif choice == "5":
            output = modify.modify_chain()
            display_panel("Result", output, "green")
        elif choice == "6":
            output = modify.modify_rule()
            display_panel("Result", output, "green")
        elif choice == "7":
            output = review.review_chains_and_rules()
            display_panel("Review", output, "cyan")
        elif choice == "8":
            output = review.analyse_chains_and_rules()
            display_panel("Analysis", output, "cyan")
        else:
            display_panel("Invalid", "[bold red]Please select a valid option.[/bold red]", "red")


def manage_templates(backend, user):
    template_keys = list(TEMPLATES.keys())

    while True:
        lines = []
        for i, key in enumerate(template_keys):
            t = TEMPLATES[key]
            lines.append(f"[bold yellow]{i+1}. {t['icon']} {t['name']}[/bold yellow] - {t['description']}")
        lines.append("[bold yellow]0. Back[/bold yellow]")

        display_panel(
            "Firewall Templates",
            "[bold cyan]Select a pre-built template to apply:[/bold cyan]\n" + "\n".join(lines),
            "cyan",
            level="2.1"
        )

        choice = get_input("[bold yellow]Enter choice: [/bold yellow]")
        if choice == "0":
            break
        if choice.isdigit() and 1 <= int(choice) <= len(template_keys):
            apply_template(template_keys[int(choice) - 1], backend, user)
        else:
            display_panel("Invalid", "[bold red]Please select a valid option.[/bold red]", "red")


def manage_presets_ui(backend):
    while True:
        presets = list_presets()

        lines = []
        if presets:
            for i, p in enumerate(presets):
                lines.append(
                    f"[bold yellow]{i+1}. {p['name']}[/bold yellow] "
                    f"(backend: {p['backend']}, created: {p['created']})"
                )
        else:
            lines.append("[bold red]No presets saved yet.[/bold red]")

        if presets:
            lines.append(f"[bold yellow]R. Rollback a preset[/bold yellow]")
            lines.append(f"[bold yellow]D. Delete a preset[/bold yellow]")
        lines.append("[bold yellow]0. Back[/bold yellow]")

        display_panel(
            "Manage Presets",
            "[bold cyan]Saved firewall presets:[/bold cyan]\n" + "\n".join(lines),
            "cyan",
            level="2.2"
        )

        if not presets:
            get_input("[bold yellow]Press Enter to go back: [/bold yellow]")
            break

        choice = get_input("[bold yellow]Enter choice (number/R/D/0): [/bold yellow]")

        if choice == "0":
            break
        elif choice.upper() == "R":
            name = get_input("[bold yellow]Enter preset name to rollback: [/bold yellow]")
            success, msg = apply_preset(name, backend)
            color = "green" if success else "red"
            display_panel("Rollback", f"[bold {color}]{msg}[/bold {color}]", color)
        elif choice.upper() == "D":
            name = get_input("[bold yellow]Enter preset name to delete: [/bold yellow]")
            if delete_preset(name):
                display_panel("Deleted", f"[bold green]Preset '{name}' deleted.[/bold green]", "green")
            else:
                display_panel("Not Found", f"[bold red]Preset '{name}' not found.[/bold red]", "red")
        elif choice.isdigit() and 1 <= int(choice) <= len(presets):
            preset = presets[int(choice) - 1]
            display_panel(
                "Preset Details",
                f"[bold cyan]Name: {preset['name']}[/bold cyan]\n"
                f"Backend: {preset['backend']}\n"
                f"Created: {preset['created']}",
                "cyan"
            )
            sub = get_input("[bold yellow]Apply this preset? [y/n]: [/bold yellow]")
            if sub.lower() == 'y':
                success, msg = apply_preset(preset['name'], backend)
                color = "green" if success else "red"
                display_panel("Apply", f"[bold {color}]{msg}[/bold {color}]", color)


def manage_firewall_status(backend):
    display_panel(
        "Firewall Status",
        f"[bold cyan]Backend: {backend.get_name()}[/bold cyan]\n"
        f"[bold yellow]Checking status...[/bold yellow]",
        "cyan"
    )

    active = backend.is_active()
    status_color = "green" if active else "red"
    status_text = "ACTIVE" if active else "INACTIVE"
    display_panel(
        "Status",
        f"[bold {status_color}]Firewall Status: {status_text}[/bold {status_color}]\n"
        f"Backend: {backend.get_name()}",
        status_color
    )

    cmd = backend.build_list_command()
    success, output = backend.execute(cmd)
    if success and output:
        display_panel("Current Rules", f"[cyan]{output}[/cyan]", "cyan")
    else:
        display_panel("Rules", "[bold yellow]Could not retrieve rules or no rules exist.[/bold yellow]", "yellow")


def manage_table(user, table_name, backend):
    add = Add(user.data["chains"])
    modify = Modify(user.data["chains"])
    delete = Delete(user.data["chains"])
    review_and_analyse = ReviewAndAnalyse(user.data["chains"])

    while True:
        display_panel(
            f"Managing Table: {table_name}",
            "[bold cyan]Select an action:[/bold cyan]\n"
            "[bold yellow]1. Add Chains and Rules\n2. Delete Chains and Rules\n"
            "3. Modify Chains and Rules\n4. Review and Analyse\n5. Back[/bold yellow]",
            "cyan",
            level="2.3"
        )
        choice = get_input("[bold yellow]Enter choice (1-5): [/bold yellow]")
        if choice == "1":
            manage_add(add, table_name, backend, user)
        elif choice == "2":
            manage_delete(delete, table_name, backend, user)
        elif choice == "3":
            manage_modify(modify, table_name, backend, user)
        elif choice == "4":
            manage_review_and_analyse(review_and_analyse, table_name, backend)
        elif choice == "5":
            user.save_user_data()
            break
        else:
            display_panel("Invalid", "[bold red]Please select a valid option.[/bold red]", "red")


def manage_add(add, table_name, backend, user):
    while True:
        display_panel(
            "Add Policies and Rules",
            "[bold cyan]Select an action:[/bold cyan]\n"
            "[bold yellow]1. Add Chain\n2. Add Rule\n3. Back[/bold yellow]",
            "cyan",
            level="2.3.1"
        )
        choice = get_input("[bold yellow]Enter choice (1-3): [/bold yellow]")
        if choice == "1":
            display_panel("Add Chain", f"[bold cyan]Adding chain to table '{table_name}'.[/bold cyan]", "cyan")
            output = add.add_chain(table_name)
            display_panel("Result", f"[bold green]{output}[/bold green]", "green")

            chain_name = add.last_chain_name
            if chain_name and chain_name in user.data["chains"]:
                chain = user.data["chains"][chain_name]
                cmd = backend.build_chain_command(table_name, chain_name, chain["hook"], chain["priority"], chain["policy"])
                if cmd:
                    if confirm_commands([cmd], backend.get_name()):
                        success, result = backend.execute(cmd)
                        color = "green" if success else "red"
                        display_panel("Firewall", f"[bold {color}]{result}[/bold {color}]", color)

        elif choice == "2":
            display_panel("Add Rule", f"[bold cyan]Adding rule to table '{table_name}'.[/bold cyan]", "cyan")
            output = add.add_rule()
            display_panel("Result", f"[bold green]{output}[/bold green]", "green")

            chain_name = add.last_chain_name
            last_rule = add.last_rule
            if chain_name and last_rule and chain_name in user.data["chains"]:
                cmd = backend.build_add_rule_command(table_name, chain_name, last_rule)
                if cmd:
                    if confirm_commands([cmd], backend.get_name()):
                        success, result = backend.execute(cmd)
                        color = "green" if success else "red"
                        display_panel("Firewall", f"[bold {color}]{result}[/bold {color}]", color)

        elif choice == "3":
            break
        else:
            display_panel("Invalid", "[bold red]Please select a valid option.[/bold red]", "red")


def manage_delete(delete, table_name, backend, user):
    while True:
        display_panel(
            "Delete Policies and Rules",
            "[bold cyan]Select an action:[/bold cyan]\n"
            "[bold yellow]1. Delete Chain\n2. Delete Rule\n3. Back[/bold yellow]",
            "cyan",
            level="2.3.2"
        )
        choice = get_input("[bold yellow]Enter choice (1-3): [/bold yellow]")
        if choice == "1":
            chain_name = get_input("[bold yellow]Enter chain name to delete: [/bold yellow]")
            if chain_name in user.data["chains"]:
                cmd = backend.build_delete_chain_command(table_name, chain_name)
                if cmd:
                    if confirm_commands([cmd], backend.get_name()):
                        success, result = backend.execute(cmd)
                        color = "green" if success else "red"
                        display_panel("Firewall", f"[bold {color}]{result}[/bold {color}]", color)
                        if success:
                            del user.data["chains"][chain_name]
                            display_panel("Deleted", f"[bold green]Chain '{chain_name}' deleted.[/bold green]", "green")
                        else:
                            display_panel("Error", f"[bold red]Backend delete failed. Chain '{chain_name}' kept in data.[/bold red]", "red")
                else:
                    del user.data["chains"][chain_name]
                    display_panel("Deleted", f"[bold green]Chain '{chain_name}' deleted.[/bold green]", "green")
            else:
                display_panel("Not Found", f"[bold red]Chain '{chain_name}' not found.[/bold red]", "red")

        elif choice == "2":
            output = delete.delete_rule()
            display_panel("Result", output, "green")

        elif choice == "3":
            break
        else:
            display_panel("Invalid", "[bold red]Please select a valid option.[/bold red]", "red")


def manage_modify(modify, table_name, backend, user):
    while True:
        display_panel(
            "Modify Policies and Rules",
            "[bold yellow]1. Modify Chain\n2. Modify Rule\n3. Back[/bold yellow]",
            "cyan"
        )
        choice = get_input("[bold yellow]Enter choice (1-3): [/bold yellow]")
        if choice == "1":
            output = modify.modify_chain()
            display_panel("Result", output, "green")
        elif choice == "2":
            output = modify.modify_rule()
            display_panel("Result", output, "green")
        elif choice == "3":
            break
        else:
            display_panel("Invalid", "[bold red]Please try again.[/bold red]", "red")


def manage_review_and_analyse(review_and_analyse, table_name, backend):
    while True:
        display_panel(
            "Review and Analyse",
            "[bold yellow]1. Review Chains and Rules\n2. Analyze Chains and Rules\n3. Live Firewall Status\n4. Back[/bold yellow]",
            "cyan"
        )
        choice = get_input("[bold yellow]Enter choice (1-4): [/bold yellow]")
        if choice == "1":
            output = review_and_analyse.review_chains_and_rules()
            display_panel("Review", output, "cyan")
        elif choice == "2":
            output = review_and_analyse.analyse_chains_and_rules()
            display_panel("Analysis", output, "cyan")
        elif choice == "3":
            cmd = backend.build_list_command(table_name)
            success, output = backend.execute(cmd)
            if success:
                display_panel("Live Rules", f"[cyan]{output}[/cyan]", "cyan")
            else:
                display_panel("Error", f"[bold red]{output}[/bold red]", "red")
        elif choice == "4":
            break
        else:
            display_panel("Invalid", "[bold red]Please try again.[/bold red]", "red")


def main():
    display_panel(
        "Welcome to IntelWall",
        "[bold cyan]IntelWall[/bold cyan] - Intelligent Firewall Rule Manager\n\n"
        "Features:\n"
        "- [bold yellow]Pre-built templates[/bold yellow] - Apply security profiles instantly\n"
        "- [bold yellow]Multi-backend support[/bold yellow] - nftables, iptables, UFW\n"
        "- [bold yellow]Named presets[/bold yellow] - Save and rollback firewall states\n"
        "- [bold yellow]Live management[/bold yellow] - Add, modify, delete rules in real-time\n",
        "cyan",
        level="1"
    )

    user = authenticate_user()
    root_ok = check_root()

    backend, real_mode = choose_backend()
    if backend is None:
        display_panel(
            "Demo Mode",
            "[bold yellow]Running in demo mode. Rules will be stored in JSON only.[/bold yellow]",
            "yellow"
        )

    while True:
        backend_label = backend.get_name() if backend else "none (demo mode)"
        menu_lines = (
            "[bold yellow]1. Quick Apply Template[/bold yellow] - Apply pre-built firewall profiles\n"
            "[bold yellow]2. Manage Firewall Rules[/bold yellow] - Add/Modify/Delete chains and rules\n"
            "[bold yellow]3. Manage Presets[/bold yellow] - Save/Load/Rollback named presets\n"
        )
        if backend:
            menu_lines += "[bold yellow]4. Firewall Status[/bold yellow] - View live firewall rules\n"
        menu_lines += "[bold yellow]5. Switch Backend[/bold yellow] - Change firewall backend\n"
        menu_lines += "[bold yellow]0. Exit[/bold yellow]"

        display_panel(
            "Main Menu",
            f"[bold cyan]Active Backend: {backend_label}[/bold cyan]\n\n" +
            "[bold cyan]Select an action:[/bold cyan]\n" + menu_lines,
            "cyan",
            level="1"
        )

        choice = get_input("[bold yellow]Enter choice: [/bold yellow]")

        if choice == "1":
            if backend:
                manage_templates(backend, user)
            else:
                display_panel(
                    "Demo Mode",
                    "[bold yellow]Templates require a firewall backend.\nRun on Linux with nftables/iptables/UFW to use templates.[/bold yellow]",
                    "yellow"
                )
        elif choice == "2":
            if backend:
                table_name = choose_table()
                if table_name:
                    manage_table(user, table_name, backend)
            else:
                manage_demo_rules(user)
        elif choice == "3":
            if backend:
                manage_presets_ui(backend)
            else:
                display_panel(
                    "Demo Mode",
                    "[bold yellow]Presets require a firewall backend.\nRun on Linux with nftables/iptables/UFW to use presets.[/bold yellow]",
                    "yellow"
                )
        elif choice == "4" and backend:
            manage_firewall_status(backend)
        elif choice == "5":
            backend, real_mode = choose_backend()
            if backend:
                display_panel("Switched", f"[bold green]Now using: {backend.get_name()}[/bold green]", "green")
        elif choice == "0":
            user.save_user_data()
            display_panel("Goodbye", "[bold cyan]IntelWall shutting down. Stay safe![/bold cyan]", "cyan")
            break
        else:
            display_panel("Invalid", "[bold red]Please select a valid option.[/bold red]", "red")


if __name__ == "__main__":
    main()

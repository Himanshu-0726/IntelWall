import subprocess
import os
from abc import ABC, abstractmethod


class FirewallBackend(ABC):

    @abstractmethod
    def is_available(self):
        pass

    @abstractmethod
    def is_active(self):
        pass

    @abstractmethod
    def get_name(self):
        pass

    @abstractmethod
    def build_chain_command(self, table, chain_name, hook, priority, policy):
        pass

    @abstractmethod
    def build_add_rule_command(self, table, chain, rule_dict):
        pass

    @abstractmethod
    def build_delete_chain_command(self, table, chain):
        pass

    @abstractmethod
    def build_delete_rule_command(self, table, chain, identifier):
        pass

    @abstractmethod
    def build_list_command(self, table=None):
        pass

    @abstractmethod
    def build_flush_command(self, table=None):
        pass

    @abstractmethod
    def backup(self):
        pass

    @abstractmethod
    def restore(self, state):
        pass

    def run_command(self, cmd, require_root=True):
        if require_root and os.name != 'nt' and os.geteuid() != 0:
            cmd = ["sudo"] + cmd
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=30
            )
            return result.returncode == 0, result.stdout.strip() or result.stderr.strip()
        except FileNotFoundError:
            return False, f"Command '{cmd[0]}' not found. Is it installed?"
        except subprocess.TimeoutExpired:
            return False, "Command timed out after 30 seconds."
        except Exception as e:
            return False, str(e)

    def execute(self, cmd, confirm=True):
        success, output = self.run_command(cmd)
        return success, output

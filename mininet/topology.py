"""CHRONOS topology: every endpoint/authority is a distinct Mininet host."""
from mininet.topo import Topo


class ChronosTopo(Topo):
    def build(self, authorities: int = 4, coordinator: bool = False):
        switch = self.addSwitch("s1")
        for name in ("A", "B"):
            host = self.addHost(name)
            self.addLink(host, switch)
        for index in range(1, authorities + 1):
            host = self.addHost(f"R{index}")
            self.addLink(host, switch)
        if coordinator:
            host = self.addHost("C")
            self.addLink(host, switch)

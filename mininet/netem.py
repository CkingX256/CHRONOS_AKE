"""Apply impairment once, on a sending host's egress interface."""
from __future__ import annotations


def configure_egress(host, delay_ms: float, loss_percent: float, bandwidth_mbps: float,
                     jitter_ms: float = 0.0, loss_model: str = "iid",
                     gilbert: dict[str, float] | None = None) -> dict:
    interface = str(host.defaultIntf())
    host.cmd(f"tc qdisc del dev {interface} root 2>/dev/null")
    limit_kbit = max(1, int(bandwidth_mbps * 1000))
    parts = [f"delay {delay_ms}ms"]
    if jitter_ms:
        parts[0] += f" {jitter_ms}ms distribution normal"
    if loss_model == "iid":
        parts.append(f"loss {loss_percent}%")
    elif loss_model == "gilbert":
        if gilbert is None:
            raise ValueError("Gilbert loss requires p_gb, p_bg, loss_g, and loss_b")
        required = {"p_gb", "p_bg", "loss_g", "loss_b"}
        if set(gilbert) != required or any(not 0 <= float(gilbert[key]) <= 1 for key in required):
            raise ValueError("invalid Gilbert profile")
        # tc-netem order is P, R, 1-H, 1-K: enter-bad,
        # exit-bad, bad-state loss, good-state loss.
        parts.append(
            "loss gemodel "
            f"{100 * gilbert['p_gb']}% {100 * gilbert['p_bg']}% "
            f"{100 * gilbert['loss_b']}% {100 * gilbert['loss_g']}%"
        )
    else:
        raise ValueError(f"unknown loss model: {loss_model}")
    command = (
        f"tc qdisc add dev {interface} root handle 1: netem {' '.join(parts)} rate {limit_kbit}kbit"
    )
    output = host.cmd(command)
    actual = host.cmd(f"tc -s qdisc show dev {interface}")
    return {"host": host.name, "interface": interface, "command": command, "output": output,
            "actual": actual, "loss_model": loss_model, "gilbert": gilbert}


def clear_egress(host) -> None:
    host.cmd(f"tc qdisc del dev {host.defaultIntf()} root 2>/dev/null")
